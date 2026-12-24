/*
 * DuetOS — desktop UI widget toolkit: implementation.
 *
 * Companion to widget.h — see there for the widget tree shape,
 * the per-widget vtable (paint / hit-test / handle-event), and
 * the catalog of built-in widgets.
 *
 * WHAT
 *   Owns every native (non-Win32-PE) UI element the desktop
 *   draws: taskbar, start menu, network flyout, file manager,
 *   notes app, calendar, clock app, calculator, theme picker,
 *   pentest GUI, login screen widgets, etc. Each widget is
 *   a struct + a vtable pointer; the compositor walks the
 *   widget tree once per frame and asks each visible widget
 *   to paint itself.
 *
 * HOW
 *   Widget tree is rooted in the desktop singleton. Layout is
 *   manual (no flex / constraint solver) — each widget knows
 *   its own absolute rect and updates it on parent-resize.
 *   Input dispatch: mouse events hit-test top-down, keyboard
 *   events go to the focused widget.
 *
 *   Theme state (colours, font metrics) is read from the
 *   theme singleton (drivers/video/theme.h) so a single
 *   `theme dark` shell command repaints every widget without
 *   per-widget knowledge.
 *
 * WHY THIS FILE IS LARGE
 *   ~30 distinct widget types, each with paint + event +
 *   layout code. Splitting per-widget would scatter the
 *   tree-walk and the theme-bind plumbing; for now they share
 *   a TU and section banners group related widgets together.
 */

#include "drivers/video/widget.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "debug/probes.h"
#include "drivers/gpu/modeset.h"
#include "drivers/input/input_source.h"
#include "drivers/input/ps2mouse.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/bsp_tiling.h"
#include "drivers/video/calendar.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/clipboard_utf8.h"
#include "drivers/video/console.h"
#include "drivers/video/contrast.h"
#include "drivers/video/cursor.h"
#include "drivers/video/desktop_gadgets.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/dialog.h"
#include "i18n/live_ui_hooks.h"
#include "drivers/video/dnd.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/gui_send_service.h"
#include "drivers/video/magnifier.h"
#include "drivers/video/menu.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/shadow.h"
#include "drivers/video/snap_zone_core.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"
#include "drivers/video/volume_flyout.h"
#include "drivers/video/wallpaper.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/window_refit.h"
#include "drivers/video/window_tabs.h"
#include "mm/kheap.h"
#include "security/broker.h"
#include "security/guard_prompt_screen.h"
#include "security/login.h"
#include "security/secure_attention.h"

namespace duetos::drivers::video
{

namespace
{

// Widget table. Flat array sized for boot-time widgets; grows to
// a dynamic structure once there are more than a handful on
// screen. 32 accommodates the Calculator app's 4x4 keypad
// (16 buttons) plus reserve for another app of similar size.
constexpr u32 kMaxWidgets = 32;
constinit ButtonWidget g_widgets[kMaxWidgets] = {};
constinit u32 g_widget_count = 0;

// Previous left-button state for edge detection. PS/2 mouse
// packets report absolute button state, not press / release
// events — the router has to diff against the prior sample.
constinit bool g_prev_left_down = false;

// Resolve a button's effective absolute bounds. When the button
// has an owning window, its stored (x, y) are offsets into that
// window's client area (inside the 2-px border and below the
// theme-specific title bar); otherwise they're absolute
// framebuffer coordinates. Returns false if the button has a
// dead owner — caller should skip paint + hit-test.
bool EffectiveButtonPos(const ButtonWidget& b, u32* ax, u32* ay)
{
    if (b.owner == kWindowInvalid)
    {
        *ax = b.x;
        *ay = b.y;
        return true;
    }
    u32 cx = 0, cy = 0;
    if (!WindowGetClientRect(b.owner, &cx, &cy, nullptr, nullptr))
    {
        return false;
    }
    *ax = cx + b.x;
    *ay = cy + b.y;
    return true;
}

bool PointInButton(const ButtonWidget& b, u32 x, u32 y)
{
    u32 bx = 0, by = 0;
    if (!EffectiveButtonPos(b, &bx, &by))
    {
        return false;
    }
    if (x < bx || x >= bx + b.w || y < by || y >= by + b.h)
    {
        return false;
    }
    // Window-local widgets only fire when their owner is the
    // topmost window at the click point. Stops a click that
    // visually lands on a foreground window from waking a
    // button that's hidden under that window.
    if (b.owner != kWindowInvalid)
    {
        if (WindowTopmostAt(x, y) != b.owner)
        {
            return false;
        }
    }
    return true;
}

// Saturating per-channel lighten — forward declaration of the
// helper defined further down this TU (just before WindowDraw).
// Buttons want the same "lifted top, settled bottom" gradient
// look as the rest of the chrome.
u32 LightenRgb(u32 rgb, u32 amount);
u32 DarkenRgb(u32 rgb, u32 amount);

// Resolve a window's effective title-bar height: explicit
// per-window value wins; otherwise sample the active theme's
// `title_bar_height`; otherwise fall back to the historical
// 22-px default. Single source of truth — paint + hit-test
// paths both consult titlebar_buttons.h so a theme switch can't
// desync the chrome and the click target.
u32 EffectiveTitleHeight(const WindowChrome& w)
{
    return ResolveTitlebarHeight(w.title_height, ThemeCurrent().title_bar_height);
}

TitlebarButtonRects EffectiveTitlebarButtons(const WindowChrome& w)
{
    const Theme& t = ThemeCurrent();
    const u32 eff_title_h = ResolveTitlebarHeight(w.title_height, t.title_bar_height);
    if (IsDuetAeroTheme(ThemeCurrentId()))
    {
        const AeroTitlebarButtonRects ab = ComputeAeroTitlebarButtons(w.x, w.y, w.w, eff_title_h, false);
        return TitlebarButtonRects{ab.present, ab.min, ab.max, ab.close};
    }
    return ComputeTitlebarButtonRects(w.x, w.y, w.w, w.h, eff_title_h, t.title_button_width,
                                      t.title_close_button_width);
}

void PaintButton(const ButtonWidget& b)
{
    u32 bx = 0, by = 0;
    if (!EffectiveButtonPos(b, &bx, &by))
    {
        return; // dead owner window — skip silently
    }
    u32 cur_x = 0;
    u32 cur_y = 0;
    OverlayCursorFor(OverlaySurface::Desktop, &cur_x, &cur_y);
    const bool hovered = PointInButton(b, cur_x, cur_y);
    const bool active_control = b.pressed || hovered;
    const Theme& theme = ThemeCurrent();
    const bool rounded_modern = (theme.surface_radius > 0U && ThemeTactilityEffective());

    if (active_control && b.w > 0 && b.h > 0 && !rounded_modern)
    {
        WindowPaintFocusGlow(bx, by, b.w, b.h, /*is_pe_window=*/false);
    }
    const bool light_btn = (ChromeRgbLuma(b.colour_normal) > 128U);
    const u32 hover_fill = light_btn ? DarkenRgb(b.colour_normal, 14) : LightenRgb(b.colour_normal, 18);
    const u32 fill = b.pressed ? b.colour_pressed : (hovered ? hover_fill : b.colour_normal);
    // Top of the face: the lifted end of the gradient where one is painted.
    const u32 fill_top = (rounded_modern || b.pressed) ? fill : LightenRgb(fill, 22);

    if (rounded_modern)
    {
        const u32 shortest = (b.w < b.h) ? b.w : b.h;
        const u32 radius = (shortest / 3U < 6U) ? (shortest / 3U) : 6U;
        FramebufferFillRoundRect(bx, by, b.w, b.h, radius, fill);
        const u32 stroke = active_control ? theme.taskbar_accent : b.colour_border;
        FramebufferDrawRoundRect(bx, by, b.w, b.h, radius, stroke);
    }
    else
    {
        // Vertical gradient: lifted shade at the top fading to the
        // registered fill at the bottom. Pressed buttons skip the
        // gradient (a pressed button looks "settled" without the
        // lifted highlight band) so the press transition reads
        // visibly as a state change.
        if (b.pressed)
        {
            FramebufferFillRect(bx, by, b.w, b.h, fill);
        }
        else
        {
            FramebufferFillRectGradient(bx, by, b.w, b.h, fill_top, fill);
        }
        FramebufferDrawRect(bx, by, b.w, b.h, b.colour_border, 2);
        // 1-px ridge highlight along the inside of the top edge —
        // matches the window-chrome / taskbar / popup ridge.
        if (!b.pressed && b.w > 6 && b.h > 4)
        {
            FramebufferFillRect(bx + 2, by + 2, b.w - 4, 1, LightenRgb(fill, 50));
        }
    }
    if (b.label != nullptr)
    {
        // Centre the label inside the button. Width / height come
        // from the chrome-text dispatcher so the centring math is
        // correct under both TTF and bitmap themes; the per-role
        // height keeps the vertical anchor stable across themes.
        // The theme's label colour stays when it reads at 4.5:1 on both
        // ends of the face as painted. A luma difference let white on
        // light grey through (85 luma apart, 2.3:1).
        const u32 ink = PickReadableInk(b.colour_label, fill_top, fill);
        const u32 text_w = ChromeTextMeasure(ChromeTextRole::Body, b.label);
        const u32 text_h = ChromeTextRoleHeight(ChromeTextRole::Body);
        const u32 cx = (text_w < b.w) ? bx + (b.w - text_w) / 2 : bx + 4;
        const u32 cy = (b.h > text_h) ? by + (b.h - text_h) / 2 : by + 2;
        ChromeTextDraw(ChromeTextRole::Body, cx, cy, b.label, ink, fill);
    }
}

} // namespace

bool WidgetRegisterButton(const ButtonWidget& button)
{
    if (g_widget_count >= kMaxWidgets)
    {
        return false;
    }
    g_widgets[g_widget_count] = button;
    g_widgets[g_widget_count].pressed = false;
    ++g_widget_count;
    return true;
}

void WidgetDrawAll()
{
    for (u32 i = 0; i < g_widget_count; ++i)
    {
        PaintButton(g_widgets[i]);
    }
}

void WidgetRethemeAll(u32 normal, u32 pressed, u32 border, u32 label)
{
    for (u32 i = 0; i < g_widget_count; ++i)
    {
        if (g_widgets[i].owner != kWindowInvalid)
        {
            g_widgets[i].colour_normal = normal;
            g_widgets[i].colour_pressed = pressed;
            g_widgets[i].colour_border = border;
            g_widgets[i].colour_label = label;
        }
    }
}

bool WidgetCursorOverButton(u32 cx, u32 cy)
{
    for (u32 i = 0; i < g_widget_count; ++i)
    {
        const ButtonWidget& b = g_widgets[i];
        u32 bx = 0, by = 0;
        if (!EffectiveButtonPos(b, &bx, &by))
        {
            continue;
        }
        if (b.owner != kWindowInvalid && WindowTopmostAt(cx, cy) != b.owner)
        {
            continue;
        }
        if (cx >= bx && cx < bx + b.w && cy >= by && cy < by + b.h)
        {
            return true;
        }
    }
    return false;
}

namespace
{

// Tooltip hover state. `g_tooltip_widget` is the index of the
// widget currently under the cursor (or kWidgetInvalid). When no
// widget matches, `TaskbarHoverTooltipText` can arm a bounded
// taskbar tooltip in `g_tooltip_text`. The timer arms when the
// cursor settles on a target; if it stays for kTooltipArmTicks
// (~1s @ 100Hz), the next compose paints the label in a small
// panel near the cursor.
constexpr u32 kTooltipTextCap = 96;
constinit u32 g_tooltip_widget = kWidgetInvalid;
constinit bool g_tooltip_is_taskbar = false;
constinit char g_tooltip_text[kTooltipTextCap] = {};
constinit u64 g_tooltip_arm_tick = 0;
constinit u32 g_tooltip_cursor_x = 0;
constinit u32 g_tooltip_cursor_y = 0;
constexpr u64 kTooltipArmTicks = 100; // ~1 second at 100Hz
// Tick at which the tooltip needs a compose: the end of the hover delay, or
// at once when a painted tooltip lost its target. Each render pass renews it.
constinit u64 g_tooltip_due_tick = kUiNoDeadline;
constinit bool g_tooltip_painted = false;

// Set when an earlier deadline was armed under the compositor lock (a timer, a
// tween, a caret, a tooltip). CompositorUnlock turns it into a wake-up of the
// win-timer thread; see g_cadence_wq.
constinit bool g_cadence_kick_pending = false;

void CadenceKickLocked()
{
    g_cadence_kick_pending = true;
}

// Plan the tooltip's next compose after its target changed or went away.
void TooltipSchedule(bool armed)
{
    g_tooltip_due_tick = kUiNoDeadline;
    if (g_tooltip_painted)
    {
        g_tooltip_due_tick = 0; // erase the old one now
    }
    else if (armed)
    {
        g_tooltip_due_tick = g_tooltip_arm_tick + kTooltipArmTicks;
    }
    if (g_tooltip_due_tick != kUiNoDeadline)
    {
        CadenceKickLocked();
    }
}

bool TooltipTextsEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return a == b;
    for (u32 i = 0; i < kTooltipTextCap; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return true;
}

void CopyTooltipText(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
        return;
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

u32 FindWidgetAt(u32 cx, u32 cy)
{
    for (u32 i = 0; i < g_widget_count; ++i)
    {
        const ButtonWidget& b = g_widgets[i];
        u32 bx = 0, by = 0;
        if (!EffectiveButtonPos(b, &bx, &by))
            continue;
        if (cx >= bx && cx < bx + b.w && cy >= by && cy < by + b.h)
            return i;
    }
    return kWidgetInvalid;
}

// ButtonWidget::owner is an internal compositor slot, not a public HWND.
// Ring-3 window slots can be generation-reused, so every binding must leave
// the table before WindowClose makes the slot available to WindowRegister.
// Compacting keeps the fixed table reusable and avoids adding a second
// generation field to a kernel-native widget descriptor.
u32 PurgeWidgetsForOwner(WindowHandle owner)
{
    if (owner == kWindowInvalid)
    {
        return 0;
    }

    u32 write = 0;
    for (u32 read = 0; read < g_widget_count; ++read)
    {
        if (g_widgets[read].owner == owner)
        {
            continue;
        }
        if (write != read)
        {
            g_widgets[write] = g_widgets[read];
        }
        ++write;
    }

    const u32 removed = g_widget_count - write;
    for (u32 i = write; i < g_widget_count; ++i)
    {
        g_widgets[i] = {};
    }
    g_widget_count = write;
    if (removed != 0)
    {
        // Compaction invalidates every cached widget index, even when the
        // hovered widget itself survived and merely shifted left.
        g_tooltip_widget = kWidgetInvalid;
        if (!g_tooltip_is_taskbar)
        {
            g_tooltip_arm_tick = 0;
        }
    }
    return removed;
}

} // namespace

bool WidgetTooltipTrack(u32 cx, u32 cy, u64 now_tick)
{
    // What this returns once the tooltip on the screen no longer belongs to
    // what is under the pointer: the caller composes in this packet. (When it
    // cannot, the schedule below has the win-timer do it.)
    const bool dropped = g_tooltip_painted;
    // A widget or a dock control under an overlay is not under the pointer.
    const OverlaySurface on = OverlaySurfaceAt(cx, cy);
    if (on != OverlaySurface::Desktop && on != OverlaySurface::Taskbar)
    {
        g_tooltip_widget = kWidgetInvalid;
        g_tooltip_is_taskbar = false;
        g_tooltip_text[0] = '\0';
        g_tooltip_arm_tick = now_tick;
        g_tooltip_cursor_x = cx;
        g_tooltip_cursor_y = cy;
        TooltipSchedule(false);
        return dropped;
    }
    const u32 hit = (on == OverlaySurface::Desktop) ? FindWidgetAt(cx, cy) : kWidgetInvalid;
    if (hit != kWidgetInvalid)
    {
        bool changed = false;
        if (g_tooltip_is_taskbar || hit != g_tooltip_widget)
        {
            changed = dropped;
            g_tooltip_is_taskbar = false;
            g_tooltip_text[0] = '\0';
            g_tooltip_widget = hit;
            g_tooltip_arm_tick = now_tick;
            TooltipSchedule(true);
        }
        g_tooltip_cursor_x = cx;
        g_tooltip_cursor_y = cy;
        return changed;
    }
    const char* tb_tip = (on == OverlaySurface::Taskbar) ? TaskbarHoverTooltipText(cx, cy) : nullptr;
    if (tb_tip != nullptr && tb_tip[0] != '\0')
    {
        bool changed = false;
        if (!g_tooltip_is_taskbar || !TooltipTextsEqual(g_tooltip_text, tb_tip))
        {
            changed = dropped;
            CopyTooltipText(g_tooltip_text, sizeof(g_tooltip_text), tb_tip);
            g_tooltip_is_taskbar = true;
            g_tooltip_widget = kWidgetInvalid;
            g_tooltip_arm_tick = now_tick;
            TooltipSchedule(true);
        }
        g_tooltip_cursor_x = cx;
        g_tooltip_cursor_y = cy;
        return changed;
    }
    g_tooltip_widget = kWidgetInvalid;
    g_tooltip_is_taskbar = false;
    g_tooltip_text[0] = '\0';
    g_tooltip_arm_tick = now_tick;
    g_tooltip_cursor_x = cx;
    g_tooltip_cursor_y = cy;
    TooltipSchedule(false);
    return dropped;
}

void WidgetTooltipRender()
{
    g_tooltip_painted = false;
    g_tooltip_due_tick = kUiNoDeadline;
    // Something may have opened over the control since the pointer last moved.
    if (OverlaySurfaceAt(g_tooltip_cursor_x, g_tooltip_cursor_y) !=
        (g_tooltip_is_taskbar ? OverlaySurface::Taskbar : OverlaySurface::Desktop))
        return;
    const char* label = nullptr;
    if (g_tooltip_is_taskbar)
    {
        if (g_tooltip_text[0] != '\0')
            label = g_tooltip_text;
    }
    else if (g_tooltip_widget != kWidgetInvalid && g_tooltip_widget < g_widget_count)
    {
        const WindowHandle owner = g_widgets[g_tooltip_widget].owner;
        if (!WindowIsVisible(owner) || WindowTopmostAt(g_tooltip_cursor_x, g_tooltip_cursor_y) != owner)
        {
            g_tooltip_widget = kWidgetInvalid;
            return;
        }
        label = g_widgets[g_tooltip_widget].label;
    }
    if (label == nullptr || label[0] == '\0')
        return;
    // Hover-time check: only render if the target has been
    // hovered for ≥ kTooltipArmTicks. The mouse loop tracks
    // this; we read TimerTicks here to compare so a paused
    // ticker doesn't trip a tooltip.
    const u64 now = duetos::arch::TimerTicks();
    if (now < g_tooltip_arm_tick || now - g_tooltip_arm_tick < kTooltipArmTicks)
    {
        g_tooltip_due_tick = g_tooltip_arm_tick + kTooltipArmTicks;
        return;
    }
    const u32 lw = ChromeTextMeasure(ChromeTextRole::Caption, label);
    if (lw == 0)
        return;
    g_tooltip_painted = true;
    const u32 pad = 4;
    const u32 lh = ChromeTextRoleHeight(ChromeTextRole::Caption);
    const u32 panel_w = lw + 2 * pad;
    const u32 panel_h = lh + 2 * pad;
    // Anchor below the cursor by 16 px so the panel doesn't
    // sit under the pointer sprite; flip above the cursor when
    // near the bottom edge (e.g. hovering the bottom taskbar).
    const auto fb = FramebufferGet();
    u32 px = g_tooltip_cursor_x + 12;
    u32 py = g_tooltip_cursor_y + 16;
    if (px + panel_w > fb.width)
        px = (fb.width > panel_w) ? fb.width - panel_w : 0;
    if (py + panel_h > fb.height)
        py = (g_tooltip_cursor_y > panel_h + 10) ? (g_tooltip_cursor_y - panel_h - 10) : 0;
    const Theme& theme = ThemeCurrent();
    if (theme.aurora_wallpaper && ThemeTactilityEffective())
    {
        const bool light = ChromeRgbLuma(theme.desktop_bg) > 128U;
        const u32 tip_tint = light ? 0xCCF2F5F9U : 0xCC131B25U;
        const u32 tip_fg = light ? 0x00111A24U : 0x00EEF3F9U;
        const u32 tip_border = light ? 0x00C2CBD6U : 0x00323E4EU;
        constexpr u32 kTipRadius = 6U;
        RenderSoftShadow(static_cast<i32>(px), static_cast<i32>(py), panel_w, panel_h, 10U, 120U, 0x000000U);
        FramebufferApplyBackdropBlur(px, py, panel_w, panel_h, 4U, 2U, tip_tint, kTipRadius);
        FramebufferDrawRoundRect(px, py, panel_w, panel_h, kTipRadius, tip_border);
        ChromeTextDraw(ChromeTextRole::Caption, px + pad, py + pad, label, tip_fg, tip_tint & 0x00FFFFFFU);
        return;
    }
    constexpr u32 kTipBg = 0x00FFFFD0; // pale-yellow (Win9x convention)
    constexpr u32 kTipFg = 0x00101020;
    constexpr u32 kTipBorder = 0x00606078;
    FramebufferFillRect(px, py, panel_w, panel_h, kTipBg);
    FramebufferDrawRect(px, py, panel_w, panel_h, kTipBorder, 1);
    ChromeTextDraw(ChromeTextRole::Caption, px + pad, py + pad, label, kTipFg, kTipBg);
}

namespace
{

struct RegisteredWindow
{
    WindowChrome chrome;
    // Title pointer always points at `mut_title` on this same
    // struct (register-time copy from the caller's string);
    // SetWindowText overwrites the buffer in place so the
    // pointer stays stable.
    const char* title;
    char mut_title[kWindowTitleStorage];
    // Duet-era optional subtitle. Empty string until
    // WindowSetSubtitle is called. Themes that don't render it
    // ignore the field; the storage is unconditional so the
    // accessor always returns a stable pointer.
    char mut_subtitle[kWindowSubtitleStorage];
    WindowContentFn content_fn; // nullable per-window content drawer
    void* content_cookie;
    WindowWheelFn wheel_fn;           // nullable per-window wheel handler
    WindowScrollbarSurface scrollbar; // most-recent scrollbar geometry
    WindowScrollSetFn scroll_fn;      // nullable scrollbar-input callback
    u64 owner_pid;                    // 0 = kernel-owned boot window, >0 = ring-3 pid
    u64 owner_tid;                    // immutable creating Task id; never a Task pointer
    u32 generation;                   // public HWND generation (non-zero, non-wrapping)
    WinGdiPrim prims[kWinDisplayListDepth];
    u32 prim_count;
    alignas(8) u8 blit_pool[kWinBlitPoolBytes];
    u32 blit_pool_used; // bytes consumed since the last list reset
    // Clip region installed by WindowClientSetClip. `clip_pool_off` is
    // where the current region is snapshotted in blit_pool for the
    // primitives of this paint cycle (kWinGdiNoOffset = not yet).
    gdiraster::GdiClipRect clip[kWinClipMaxRects];
    u32 clip_count;
    u32 clip_pool_off;
    bool clip_enabled;
    // Per-window Win32 longs — backs SetWindowLongPtr /
    // GetWindowLongPtr for GWLP_WNDPROC, GWLP_USERDATA, and
    // two extras.
    u64 longs[kWinLongSlots];
    WindowHandle parent; // kWindowInvalid if top-level
    // Pre-maximize / pre-snap bounds snapshot. Stored when entering maximize
    // or an edge/corner snap so WindowRestore can put the window back where
    // it was. Preserved while `maximized || snapped`.
    u32 saved_x, saved_y, saved_w, saved_h;
    // Window transition animation state. `anim_active` gates
    // the rest. `anim_post_action` runs at the moment the
    // animation lands on its final rect:
    //   0 = none — chrome stays at the target rect.
    //   1 = hide-on-complete (minimize) — at completion the
    //       rect is rolled back to `anim_start_*` so the next
    //       SW_SHOW restores to the pre-minimize geometry, and
    //       `visible` is cleared.
    // See `WindowAnimate` / `WindowAnimateStepAll` for the
    // interpolation math.
    u32 anim_start_x, anim_start_y, anim_start_w, anim_start_h;
    u32 anim_target_x, anim_target_y, anim_target_w, anim_target_h;
    u8 anim_remaining_ticks;
    u8 anim_total_ticks;
    u8 anim_ease;        // WindowAnimEase value
    u8 anim_post_action; // 0 = none, 1 = hide on completion
    bool anim_active;
    bool alive;
    bool retired; // saturated or native-raw slot; never allocated again
    // External native apps still retain raw WindowHandle slots. Only a ring-3
    // generation, whose consumers hold opaque HWNDs, is safe to reuse.
    bool ring3_generation;
    bool visible;
    // Foreground lock: set when a ring-3 creator/shower was refused activation.
    // Such a window sits at the bottom of z-order and is never promoted by the
    // kernel focus fallbacks (close/minimize/hide/workspace switch). Cleared
    // only by WindowRaise (explicit user or permitted activation).
    // GAP: an older user window buried by a later refused ShowWindow also stays out of the fallback until raised.
    bool no_focus_fallback;
    bool dirty;     // set by InvalidateRect; cleared by BeginPaint / WindowDrainPaints
    bool maximized; // true while WindowMaximize has been applied without a Restore
    bool snapped;   // true while WindowSnap* has been applied without Restore/Resize
    bool pinned;    // taskbar UI hint — affects active-tab dot size
    // Periodic repaint requested by the window's owner (0 = none) and the
    // tick of the last one served; see WindowSetRepaintPeriod.
    u32 repaint_period_ticks;
    u64 repaint_last_tick;
    // Per-window opacity. 0xFF = fully opaque (default). Values
    // below dim the window by alpha-blending a black overlay
    // with alpha = (0xFF - opacity) AFTER chrome / content
    // paint. Cheap fake-transparency that doesn't need a real
    // compositor backbuffer — blends toward the desktop's dark
    // ink rather than the surface beneath, but the visual
    // "fading window" cue still reads correctly.
    u8 opacity;
    // Per-window PE-requested cursor shape. When a Win32 PE app
    // calls `SetCursor(hCursor)`, the SYS_GDI_SET_CURSOR handler
    // resolves which of the caller's windows the cursor is over
    // and writes the requested shape here. The mouse-loop hit-test
    // in `boot_tasks.cpp` consults this slot before falling back
    // to its default Arrow when no kernel-owned shape rule (resize
    // band / Hand-button / Notes IBeam) matched. `requested_set`
    // gates the lookup so a window that never called SetCursor
    // doesn't accidentally pin Arrow — kernel hit-test rules
    // (Hand, IBeam, resize) still win over an explicit Arrow when
    // the slot is unset, but lose to a PE's explicit Arrow when
    // it is set. Cleared on WindowClose so a reused slot (when
    // dynamic re-use lands) doesn't carry stale state. Encoded as
    // `u8` matching `CursorShape` enum width so the field stays
    // a single byte and the surrounding `_pad` accounts for it.
    u8 requested_cursor; // CursorShape value
    bool requested_cursor_set;
    u32* present_pixels; // dynamically allocated BGRA8888 swapchain/present buffer
    u32 present_w;
    u32 present_h;
    // Bumped (from g_gdi_version_seq, so unique across slot reuse) on
    // every change that can alter composed client pixels: a display-list
    // append or reset and a present-buffer swap. Keys the GetPixel tile.
    u64 gdi_version;
};

constinit RegisteredWindow g_windows[kMaxWindows] = {};

// ---------------------------------------------------------------
// GDI display-list payload records and replay.
//
// Variable-size primitive data (clip rect lists, polygon vertices,
// pattern tiles, long text) lives in the window's payload pool
// (RegisteredWindow::blit_pool) at 8-byte-aligned offsets; a WinGdiPrim
// refers to it by offset. Every record is written by the kernel from
// validated input, and every offset is range-checked again on replay.
// ---------------------------------------------------------------

struct GdiShapeRec
{
    u32 shape;
    u32 winding;
    u32 pat_off; // kWinGdiNoOffset = solid brush
    u32 pat_w;
    u32 pat_h;
    i32 org_x;
    i32 org_y;
    u32 ncontours;
    u32 npts;
    u32 data_off; // u32 counts[ncontours] then GdiPoint pts[npts]
};

struct GdiStrokeRec
{
    gdiraster::GdiPen pen;
    u32 shape;
    u32 inside;
    u32 npts;
    u32 data_off; // GdiPoint pts[npts]
};

struct GdiBlitRec
{
    u32 rop3;
    u32 rgb;
    u32 pat_off;
    u32 pat_w;
    u32 pat_h;
    i32 org_x;
    i32 org_y;
};

struct GdiTextRec
{
    gdiraster::GlyphLookupFn glyph;
    u32 len;
    u32 glyph_h;
    u32 cell_w;
    u32 cell_h;
    i32 escapement;
    u32 bg;
    u32 flags;    // bit 0 opaque, bit 1 underline, bit 2 strikeout
    u32 data_off; // char text[len]
};

// Scratch for polygon fills and wide strokes during replay. Guarded by
// the compositor mutex, which every replay and readback caller holds.
// One GdiCross (48 B) per vertex: the active-edge table of FillPolygon.
constinit gdiraster::GdiCross g_gdi_cross[kWinGdiMaxPoints] = {};
constinit gdiraster::GdiPoint g_gdi_stroke_pts[kWinGdiMaxPoints] = {};
constinit u32 g_gdi_stroke_counts[kWinGdiMaxPoints / 3] = {};

// Raster-work budgets for display-list replay, in gdiraster work units
// (see GdiTarget::Charge): every primitive -- fills, pattern brushes,
// destination-reading raster ops, lines, outlines, text and blits --
// charges its pixels, clip searches and clip rects walked, and polygon
// fills are also capped at kPolyWorkPerCall per call. One window's
// replay spends at most kGdiWindowWorkBudget per compose and one
// compose at most kGdiComposeWorkBudget over all windows, so a hostile
// display list or clip region delays a compose by a bounded amount. A
// primitive that runs out stops and empties the window's budget (its
// later primitives draw nothing); the rest of the frame still
// composes. Guarded by the compositor mutex.
constexpr u64 kGdiWindowWorkBudget = 1ULL << 24;
constexpr u64 kGdiComposeWorkBudget = 1ULL << 26;

// Source of RegisteredWindow::gdi_version values. Compositor mutex.
constinit u64 g_gdi_version_seq = 0;

// GetPixel readback tile (64 Ki px, 256 KiB): WindowClientReadPixel
// rasters the display list once into the client-wide strip of rows
// around the pixel asked for and answers further reads in it from the
// cache until the window's gdi_version, client size or fill colour
// changes. Compositor mutex.
constexpr u32 kGdiReadTilePixels = 64u * 1024u;
using GdiReadTile = gdiraster::ReadbackTile<kGdiReadTilePixels>;
constinit GdiReadTile g_gdi_read_tile = {};

template <class R> const R* GdiPoolAt(const RegisteredWindow& w, u32 off, u64 count)
{
    if (off >= kWinBlitPoolBytes || (off % alignof(R)) != 0 || count == 0)
        return nullptr;
    if (count > (kWinBlitPoolBytes - off) / sizeof(R))
        return nullptr;
    return reinterpret_cast<const R*>(w.blit_pool + off);
}

/// Framebuffer sink: client-local pixels at screen offset (ox, oy).
struct FbGdiSink
{
    u32 ox;
    u32 oy;

    void SinkPut(i32 x, i32 y, u32 rgb)
    {
        FramebufferPutPixel(ox + static_cast<u32>(x), oy + static_cast<u32>(y), rgb);
    }
    void SinkRect(i32 x, i32 y, i32 w, i32 h, u32 rgb)
    {
        FramebufferFillRect(ox + static_cast<u32>(x), oy + static_cast<u32>(y), static_cast<u32>(w),
                            static_cast<u32>(h), rgb);
    }
    void SinkBlit(i32 x, i32 y, const u32* src, i32 w, i32 h, u32 pitch_px)
    {
        FramebufferBlit(ox + static_cast<u32>(x), oy + static_cast<u32>(y), src, static_cast<u32>(w),
                        static_cast<u32>(h), pitch_px);
    }
    u32 SinkGet(i32 x, i32 y)
    {
        return FramebufferReadComposePixel(ox + static_cast<u32>(x), oy + static_cast<u32>(y));
    }
};

bool GdiBrushFromPool(const RegisteredWindow& w, u32 rgb, u32 pat_off, u32 pat_w, u32 pat_h, i32 org_x, i32 org_y,
                      gdiraster::GdiBrush* out)
{
    out->rgb = rgb;
    out->pat = nullptr;
    out->pat_w = 0;
    out->pat_h = 0;
    out->org_x = org_x;
    out->org_y = org_y;
    if (pat_off == kWinGdiNoOffset)
        return true;
    if (pat_w == 0 || pat_h == 0 || pat_w > kWinGdiMaxPatternSide || pat_h > kWinGdiMaxPatternSide)
        return false;
    const u32* pat = GdiPoolAt<u32>(w, pat_off, static_cast<u64>(pat_w) * pat_h);
    if (pat == nullptr)
        return false;
    out->pat = pat;
    out->pat_w = pat_w;
    out->pat_h = pat_h;
    return true;
}

/// Draw one display-list primitive into `sink`, whose pixel space is
/// the window's client area (client_w x client_h, origin top-left).
/// `work` is the shared raster-work budget (never null).
template <class Sink>
void ReplayGdiPrim(Sink& sink, const RegisteredWindow& w, const WinGdiPrim& pr, u32 client_w, u32 client_h, u64* work)
{
    using namespace gdiraster;
    if (pr.kind == WinGdiPrimKind::None || pr.clip_count == kWinGdiNoOffset)
        return;
    const GdiClipRect* clip = nullptr;
    if (pr.clip_count != 0)
    {
        clip = GdiPoolAt<GdiClipRect>(w, pr.clip_off, pr.clip_count);
        if (clip == nullptr)
            return; // never draw unclipped when the clip cannot be resolved
    }
    GdiTarget<Sink> tg(&sink, static_cast<i32>(client_w), static_cast<i32>(client_h), clip, pr.clip_count,
                       (pr.rop2 == 0) ? kRop2Copy : pr.rop2);
    tg.work_budget = work;
    const i64 x = pr.x;
    const i64 y = pr.y;
    const i64 pw = pr.w;
    const i64 ph = pr.h;
    switch (pr.kind)
    {
    case WinGdiPrimKind::FillRect:
        if (pw > 0 && ph > 0)
            tg.Rect(x, y, x + pw, y + ph, pr.colour_rgb);
        break;
    case WinGdiPrimKind::Rectangle:
        RectOutline(tg, x, y, pw, ph, pr.colour_rgb);
        break;
    case WinGdiPrimKind::TextOut:
    {
        u32 n = 0;
        while (n < kWinTextOutMax && pr.text[n] != '\0')
            ++n;
        const GdiTextRun run{pr.x, pr.y, pr.text, n, Font8x8Lookup, 8, 8, 8, 0, pr.colour_rgb, 0, false, false, false};
        DrawTextRun(tg, run);
        break;
    }
    case WinGdiPrimKind::Line:
        LineSolid(tg, x, y, x + pw, y + ph, pr.colour_rgb);
        break;
    case WinGdiPrimKind::Ellipse:
        EllipseOutline(tg, x, y, pw, ph, pr.colour_rgb);
        break;
    case WinGdiPrimKind::FilledEllipse:
    {
        const GdiBrush b{pr.colour_rgb, nullptr, 0, 0, 0, 0};
        FillEllipseBrush(tg, x, y, pw, ph, b);
        break;
    }
    case WinGdiPrimKind::Pixel:
        tg.Put(x, y, pr.colour_rgb);
        break;
    case WinGdiPrimKind::Blit:
    {
        if (pw <= 0 || ph <= 0)
            break;
        const u32* src = GdiPoolAt<u32>(w, pr.pool_off, static_cast<u64>(pw) * static_cast<u64>(ph));
        if (src != nullptr)
            tg.Blit(x, y, src, pw, ph, static_cast<u32>(pw));
        break;
    }
    case WinGdiPrimKind::Shape:
    {
        const GdiShapeRec* rec = GdiPoolAt<GdiShapeRec>(w, pr.ext_off, 1);
        GdiBrush brush{};
        if (rec == nullptr ||
            !GdiBrushFromPool(w, pr.colour_rgb, rec->pat_off, rec->pat_w, rec->pat_h, rec->org_x, rec->org_y, &brush))
            break;
        if (rec->shape == kWinGdiShapeRect)
        {
            FillRectBrush(tg, x, y, pw, ph, brush);
        }
        else if (rec->shape == kWinGdiShapeEllipse)
        {
            FillEllipseBrush(tg, x, y, pw, ph, brush);
        }
        else if (rec->shape == kWinGdiShapePolygon)
        {
            if (rec->npts == 0 || rec->npts > kWinGdiMaxPoints || rec->ncontours == 0 ||
                rec->ncontours > kWinGdiMaxContours)
                break;
            const u32* counts = GdiPoolAt<u32>(w, rec->data_off, rec->ncontours);
            const GdiPoint* pts =
                GdiPoolAt<GdiPoint>(w, rec->data_off + rec->ncontours * static_cast<u32>(sizeof(u32)), rec->npts);
            if (counts == nullptr || pts == nullptr)
                break;
            u64 total = 0;
            for (u32 c = 0; c < rec->ncontours; ++c)
                total += counts[c];
            if (total != rec->npts)
                break;
            (void)FillPolygon(tg, pts, counts, rec->ncontours, 0, rec->winding != 0, brush, g_gdi_cross,
                              kWinGdiMaxPoints);
        }
        break;
    }
    case WinGdiPrimKind::Stroke:
    {
        const GdiStrokeRec* rec = GdiPoolAt<GdiStrokeRec>(w, pr.ext_off, 1);
        if (rec == nullptr || !DashValid(rec->pen))
            break;
        if (rec->shape == kWinGdiStrokeEllipse)
        {
            EllipseRing(tg, x, y, pw, ph, rec->pen.width, rec->inside != 0, rec->pen.rgb);
            break;
        }
        if (rec->npts == 0 || rec->npts > kWinGdiMaxPoints)
            break;
        const GdiPoint* pts = GdiPoolAt<GdiPoint>(w, rec->data_off, rec->npts);
        if (pts == nullptr)
            break;
        StrokeScratch scratch{g_gdi_stroke_pts,
                              kWinGdiMaxPoints,
                              g_gdi_stroke_counts,
                              kWinGdiMaxPoints / 3,
                              g_gdi_cross,
                              kWinGdiMaxPoints,
                              0,
                              0};
        (void)StrokePolyline(tg, pts, rec->npts, rec->shape == kWinGdiStrokeClosed, rec->pen, scratch);
        break;
    }
    case WinGdiPrimKind::BlitRop:
    {
        const GdiBlitRec* rec = GdiPoolAt<GdiBlitRec>(w, pr.ext_off, 1);
        GdiBrush brush{};
        if (rec == nullptr || pw <= 0 || ph <= 0 ||
            !GdiBrushFromPool(w, rec->rgb, rec->pat_off, rec->pat_w, rec->pat_h, rec->org_x, rec->org_y, &brush))
            break;
        const u32* src = nullptr;
        if (pr.pool_off != kWinGdiNoOffset)
        {
            src = GdiPoolAt<u32>(w, pr.pool_off, static_cast<u64>(pw) * static_cast<u64>(ph));
            if (src == nullptr)
                break;
        }
        BlitRop(tg, x, y, pw, ph, src, static_cast<u32>(pw), rec->rop3, brush);
        break;
    }
    case WinGdiPrimKind::TextEx:
    {
        const GdiTextRec* rec = GdiPoolAt<GdiTextRec>(w, pr.ext_off, 1);
        if (rec == nullptr || rec->len == 0 || rec->len > kWinTextLongMax || rec->glyph == nullptr)
            break;
        const char* text = GdiPoolAt<char>(w, rec->data_off, rec->len);
        if (text == nullptr)
            break;
        const GdiTextRun run{pr.x,
                             pr.y,
                             text,
                             rec->len,
                             rec->glyph,
                             rec->glyph_h,
                             rec->cell_w,
                             rec->cell_h,
                             rec->escapement,
                             pr.colour_rgb,
                             rec->bg,
                             (rec->flags & 1u) != 0,
                             (rec->flags & 2u) != 0,
                             (rec->flags & 4u) != 0};
        DrawTextRun(tg, run);
        break;
    }
    case WinGdiPrimKind::None:
    default:
        break;
    }
}
// High-water mark over g_windows. Dead, non-retired slots below this mark are
// eligible for generation-bumped reuse.
constinit u32 g_window_count = 0;

// `z_order[0]` = bottom, `z_order[count-1]` = top.
constinit BspWorkspaceManager g_bsp_mgr = {};

struct SnapPopoverOverlayState
{
    bool open;
    WindowHandle window;
    u32 btn_x;
    u32 btn_y;
    u32 btn_w;
    u32 btn_h;
    SnapGridCell hover_cell;
};

constinit SnapPopoverOverlayState g_snap_popover = {};

u8 ClassifyWindowAbiLocked(WindowHandle h)
{
    if (h >= kMaxWindows || !g_windows[h].alive)
    {
        return static_cast<u8>(ShellAbiKind::Duet);
    }
    return TaskbarClassifyTitleAbi(g_windows[h].title, g_windows[h].owner_pid);
}

bool BspWindowVisibleOnCurrentWorkspace(WindowHandle h)
{
    if (h >= kMaxWindows || !g_windows[h].alive)
    {
        return false;
    }
    return g_bsp_mgr.IsWindowVisibleOnActiveWorkspace(static_cast<u32>(h), g_windows[h].pinned);
}
// entries are indices into `g_windows`. Closed windows are removed before a
// slot can be reused, preventing duplicate/stale z-order entries.
constinit u32 g_z_order[kMaxWindows] = {};
constinit u32 g_z_order_count = 0;

// Single compositor mutex guarding every UI-side mutable: cursor
// backing, window registry, widget table, console buffer, and
// framebuffer writes. The mouse reader (drag + widget events)
// and keyboard reader (typing into the console) both acquire it
// before any Cursor* / Window* / Widget* / DesktopCompose call,
// so concurrent typing-while-dragging is race-free.
// Tagged with `kLockClassCompositor` so lockdep records every
// edge `compositor -> (other class)` that fires across the per-
// frame walk. Compositor runs from a kernel task and never holds
// another global lock across a flush — any inversion reported
// against this class is a bug worth investigating.
constinit duetos::sched::Mutex g_compositor_mutex{
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassCompositor};

// Global message wait queue. Any task blocked in
// SYS_WIN_GET_MSG parks here until PostMessage (or an input
// router) calls WindowMsgWakeAll. Single queue is sufficient
// for v1 — one wake broadcast per post, each blocker re-checks
// its own task-owned queue. Queue contents and transactions live in
// gui_message_queue.cpp; this wait queue is only the wake transport.
constinit duetos::sched::WaitQueue g_msg_wq{};

// Monotonic publication word bridging task-owned queue predicates to the
// scheduler wait queue. Producers mutate a queue/window first, publish this
// sequence with release ordering, drop external locks, and then broadcast.
// Saturation never wraps: the wait wrapper treats UINT64_MAX as permanently
// changed, preserving correctness through an unreachable-but-hostile ABA.
constinit duetos::u64 g_msg_event_sequence = 1;

// A message post can occur while the compositor mutex protects window state.
// Waking a scheduler wait queue there would add compositor -> sched to the
// lock graph. Record one pending broadcast and let CompositorUnlock perform it
// only after dropping the compositor; repeated posts collapse to one wake.
constinit bool g_msg_wake_pending = false;

// Wake transport of the win-timer thread, which sleeps until the earliest
// deadline it knows. When g_cadence_kick_pending is set, CompositorUnlock
// publishes the sequence and wakes the thread after the lock is dropped, like
// g_msg_wake_pending.
constinit duetos::sched::WaitQueue g_cadence_wq{};
constinit duetos::u64 g_cadence_sequence = 1;

constexpr duetos::u32 kMaxPendingPresentFrees = 64;
constinit void* g_pending_present_free[kMaxPendingPresentFrees] = {};
constinit duetos::u32 g_pending_present_free_count = 0;

void EnqueuePresentFreeLocked(duetos::u32* ptr)
{
    if (ptr == nullptr)
        return;
    if (g_pending_present_free_count < kMaxPendingPresentFrees)
    {
        g_pending_present_free[g_pending_present_free_count++] = ptr;
    }
}

void PublishWindowMsgEvent()
{
    constexpr duetos::u64 kSaturated = ~static_cast<duetos::u64>(0);
    duetos::u64 observed = __atomic_load_n(&g_msg_event_sequence, __ATOMIC_RELAXED);
    while (observed != kSaturated)
    {
        const duetos::u64 desired = observed + 1;
        if (__atomic_compare_exchange_n(&g_msg_event_sequence, &observed, desired, false, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED))
        {
            return;
        }
    }
}

void WakeWaitersNow(duetos::sched::WaitQueue* wq)
{
    const duetos::u64 saved_rflags = duetos::arch::ReadRflags();
    duetos::arch::Cli();
    (void)duetos::sched::WaitQueueWakeAll(wq);
    if ((saved_rflags & (1ull << 9)) != 0)
    {
        duetos::arch::Sti();
    }
}

void WakeWindowMsgWaitersNow()
{
    WakeWaitersNow(&g_msg_wq);
}

// Async keyboard state — 1 bit per VK code. The kbd-reader
// toggles bits on every press/release edge before dispatching
// the event; `WindowKeyIsDown` reads the bit. Covers both raw
// ASCII chars (0x20..0x7E) and extended codes (arrows, F-keys)
// up to 255. Kernel apps don't need this — they consume events
// from the ring directly — so this table is effectively a Win32
// compat shim.
constinit u8 g_vk_state[kWindowVkStateSize / 8] = {};
// The held keys whose press went to an overlay (the launcher, the quake shell).
constinit u8 g_vk_overlay[kWindowVkStateSize / 8] = {};

// Last KeyEvent modifier bitmask. Updated by the kbd-reader
// thread after every event so peripheral consumers (wheel
// handlers, etc.) can branch on Ctrl / Shift / Alt.
constinit u8 g_modifier_state = 0;

// Double-click threshold in scheduler ticks (10 ms each).
// Default 50 ticks (~500 ms) — Windows / GTK convention.
// Read by the kernel mouse-loop DC detector on every
// press_edge so a runtime change takes effect immediately.
constinit u32 g_dbl_click_ticks = 50;

// Mouse sensitivity scale (0..255). 128 = identity. The
// mouse reader multiplies dx/dy by (scale/128) before
// feeding the cursor + apps.
constinit u8 g_mouse_sensitivity = 128;

// Primary/secondary button-swap flag. When true the Left and
// Right button bits in each MousePacket are exchanged before
// any click routing. Persisted in SESSION.CFG (mouse.btnswap).
constinit bool g_mouse_button_swap = false;

// Mouse capture — one system-wide HWND that gets all mouse
// events regardless of cursor position, or kWindowInvalid when
// no capture is active.
constinit WindowHandle g_mouse_capture = kWindowInvalid;

// Keyboard focus — distinct from `g_active_window` (z-order
// topmost). Programs that want to steal input focus without
// raising to top use SetFocus vs SetActiveWindow.
constinit WindowHandle g_focus_hwnd = kWindowInvalid;

// Caret — a single global blinking rectangle. DesktopCompose paints it and
// WindowCaretTick flips it in between, with the configured blink period
// (`g_caret_blink_ms`, default 500 ms; 0xFFFFFFFF = INFINITE solid caret).
constinit Caret g_caret = {};
constinit u32 g_caret_blink_ms = kCaretBlinkDefaultMs;
constinit u64 g_caret_phase_start_ms = 0;
// Last tick the application moved, showed or hid the caret. The application
// normally repaints right after; WindowCaretTick composes only if it did not.
constinit u64 g_caret_moved_tick = 0;
constexpr u64 kCaretSettleTicks = 5;
constexpr u32 kCaretRgb = 0x00000000;

// The caret as it is on the screen, and the pixels below it. `direct` is false
// when the caret is too large for the underlay or something covers it.
struct CaretPaint
{
    bool valid;
    bool direct;
    bool on;
    u32 x, y, w, h;
};
constexpr u32 kCaretUnderlayMaxPixels = 2048;
constinit CaretPaint g_caret_paint = {};
constinit u32 g_caret_underlay[kCaretUnderlayMaxPixels] = {};

// Tick anchors of the tween and quake-slide animations (UiAnimSteps).
constinit bool g_anim_was_running = false;
constinit u64 g_anim_last_tick = 0;
constinit bool g_quake_was_animating = false;
constinit u64 g_quake_last_tick = 0;
// The win-timer thread last planned its sleep while the desktop was covered
// (login gate, prompt, TTY), so it knows no visual deadline.
constinit bool g_cadence_desktop_hidden = false;

// Text clipboard — CF_TEXT only for v1. Not split per-process:
// matches Win32 in that the clipboard is a system singleton.
constinit char g_clipboard[kWindowClipboardMax] = {};
constinit u32 g_clipboard_len = 0;
// Which line wrote the active clipboard: true when the writer was not the
// local console (a drsh desktop client, a ring-3 process through the Win32
// syscall, or a Remote Ctrl+Shift+V that chose it from the history). Text
// with this mark is pasted into the kernel shell on the Remote line
// (core/menu_dispatch.cpp TerminalPasteClipboard), never with the console's
// authority. Compositor-lock state, like the text.
constinit bool g_clipboard_remote = false;

// History ring for the clipboard. Each slot holds up to
// kWindowClipboardMax bytes plus a null terminator. The ring is
// front-loaded — slot 0 is the most recently displaced, slot
// kWindowClipboardHistoryDepth-1 is the oldest. New entries push
// in at slot 0 and shift older ones down; if the ring fills, the
// oldest falls off the end.
struct ClipboardHistorySlot
{
    char text[kWindowClipboardMax];
    u32 len;
    bool used;
    bool remote; // origin of this payload (g_clipboard_remote when it was active)
};
constinit ClipboardHistorySlot g_clipboard_hist[kWindowClipboardHistoryDepth] = {};

// Per-process timer table. When the scheduler tick reaches `due_tick`, a
// WM_TIMER is posted to `hwnd` with wParam = timer_id and the deadline moves
// on by whole `interval_ticks`. 32 slots is enough for many simultaneous
// SetTimer callers — upgrade to a dynamic table when needed.
//
// A slot whose `hwnd` is kWindowInvalid is a THREAD timer (Win32
// SetTimer(NULL, ...)): it posts WM_TIMER with hwnd 0 to the
// {owner_pid, owner_tid} task queue instead of a window's queue.
// Window timers keep owner_tid == 0 (their queue is the window's).
struct WindowTimerSlot
{
    bool in_use;
    u8 _pad[3];
    u32 timer_id;
    u64 owner_pid;
    u64 owner_tid; // thread timers only; 0 for window timers
    WindowHandle hwnd;
    u32 interval_ticks;
    u64 due_tick;
};
constinit WindowTimerSlot g_timers[kWindowTimersMax] = {};
// Next id handed out for a thread timer. Win32 lets the system pick
// a thread timer's id; ids stay positive in a PE32 `int` (bit 31
// clear) and never 0.
constinit u32 g_thread_timer_next_id = 1;

// Currently-active (focused) window — the one with the brightly
// painted title bar. Follows the topmost z-order slot: WindowRaise
// sets it; WindowClose may clear it. kWindowInvalid when no
// window is active.
constinit WindowHandle g_active_window = kWindowInvalid;

// Boot-mode state. Desktop == full shell; TTY == fullscreen
// console only. Kept in widget.cpp because DesktopCompose is the
// one place that needs it, and the toggle path is a single
// function — a dedicated compositor module would be over-
// engineering at v0 scale.
constinit DisplayMode g_display_mode = DisplayMode::Desktop;

// Show-Desktop snapshot: bitmask over `kMaxWindows` slots
// recording which windows were visible at the moment the user
// last triggered "show desktop". When `g_show_desktop_active` is
// true, the toggle is in its "windows hidden" state; the next
// trigger re-shows the marked windows. The snapshot is taken at
// activation time (not at every redraw) so windows that the user
// closes WHILE the desktop is shown don't get resurrected when
// the toggle releases.
constinit u32 g_show_desktop_mask = 0;
constinit bool g_show_desktop_active = false;

// Desktop fill colour observed on the most recent DesktopCompose
// pass. `WindowDrawAllOrdered` reads this when rounding window
// corners on the Duet theme — the punch primitive needs a "what
// colour was here before chrome" approximation, and the gradient
// mid-tone (= the raw desktop_rgb argument) is the cheapest
// reasonable answer until per-pixel sampling lands. Defaults to
// 0 so the corner-punch is a no-op before any compose pass has
// run (i.e. during the initial framebuffer self-test).
constinit u32 g_compose_desktop_rgb = 0;

// Muted colour used for inactive windows' title bars. Chosen
// slightly darker + desaturated versus any window's own
// `colour_title`, so the active/inactive distinction reads at a
// glance without having to match each window's palette.
constexpr u32 kInactiveTitleRgb = 0x00506070;

bool WindowValid(WindowHandle h)
{
    return h < g_window_count && g_windows[h].alive && !g_windows[h].retired;
}

} // namespace

u32 WindowPublicHandle(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return 0;
    }
    const u32 generation = g_windows[h].generation;
    if (generation == 0 || generation > kWindowHandleGenerationMask || h >= kWindowHandleSlotMask)
    {
        return 0;
    }
    return (generation << kWindowHandleGenerationShift) | (h + 1u);
}

WindowHandle WindowResolvePublicHandle(u64 hwnd)
{
    if (hwnd == 0 || (hwnd & ~static_cast<u64>(kWindowHandleAllowedMask)) != 0)
    {
        return kWindowInvalid;
    }
    const u32 value = static_cast<u32>(hwnd);
    const u32 biased_slot = value & kWindowHandleSlotMask;
    const u32 generation = (value >> kWindowHandleGenerationShift) & kWindowHandleGenerationMask;
    if (biased_slot == 0 || biased_slot > kMaxWindows || generation == 0)
    {
        return kWindowInvalid;
    }
    const WindowHandle h = biased_slot - 1u;
    if (!WindowValid(h) || g_windows[h].generation != generation)
    {
        return kWindowInvalid;
    }
    return h;
}

namespace
{

// Lighten an 0x00RRGGBB colour by `amount` per channel, saturating
// at 0xFF. Used to derive the highlight shade for the top of a
// title bar gradient. Cheap saturating add — no branch on
// channel boundaries because the per-channel sums fit in u32.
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

// Darken sibling of LightenRgb. Saturates at 0 — channels that
// would underflow clamp to 0 instead of wrapping.
u32 DarkenRgb(u32 rgb, u32 amount)
{
    const u32 r0 = (rgb >> 16) & 0xFFU;
    const u32 g0 = (rgb >> 8) & 0xFFU;
    const u32 b0 = rgb & 0xFFU;
    const u32 r = (r0 > amount) ? r0 - amount : 0U;
    const u32 g = (g0 > amount) ? g0 - amount : 0U;
    const u32 b = (b0 > amount) ? b0 - amount : 0U;
    return (r << 16) | (g << 8) | b;
}

// Aurora title-bar specular (design README §2): a white wash that
// starts at `top_alpha` on the very first row, decays to a quarter
// of that by the last row of `h`, and is simply not painted below —
// the caller passes `h = title_height / 2` so the ramp terminates
// hard at the vertical midpoint. Painted a row at a time; a title
// bar is ~30 rows, so this is ~30 blend-fills per window per
// compose, which sits well inside the budget DesktopCompose already
// spends on the per-window dim overlay.
void PaintTitleSpecular(u32 x, u32 y, u32 w, u32 h, u8 top_alpha)
{
    if (w == 0 || h == 0)
    {
        return;
    }
    const u32 bottom_alpha = static_cast<u32>(top_alpha) / 4U;
    const u32 span = static_cast<u32>(top_alpha) - bottom_alpha;
    for (u32 row = 0; row < h; ++row)
    {
        // Linear decay across the band; integer math, no float.
        const u32 a = static_cast<u32>(top_alpha) - (span * row) / h;
        FramebufferBlendFill(x, y + row, w, 1U, (a << 24) | 0x00FFFFFFU);
    }
}

// Aurora sheen hairline (design README §2): a 1-px white line along
// the very top edge whose alpha fades to nothing at both ends —
// `linear-gradient(90deg, transparent, --sheen, transparent)`.
// Approximated with a fixed number of constant-alpha segments
// rather than a per-pixel loop; at 1 px tall the banding is not
// resolvable and the cost stays at a handful of fills per window.
void PaintSheenHairline(u32 x, u32 y, u32 w, u8 peak_alpha)
{
    constexpr u32 kSegments = 16;
    if (w < kSegments || peak_alpha == 0)
    {
        return;
    }
    const u32 seg_w = w / kSegments;
    for (u32 i = 0; i < kSegments; ++i)
    {
        // Triangular envelope: 0 at both ends, peak in the middle.
        const u32 from_centre = (i * 2U < kSegments) ? (kSegments / 2U - i) : (i + 1U - kSegments / 2U);
        const u32 a = (static_cast<u32>(peak_alpha) * (kSegments / 2U - from_centre + 1U)) / (kSegments / 2U + 1U);
        if (a == 0)
        {
            continue;
        }
        FramebufferBlendFill(x + i * seg_w, y, seg_w, 1U, (a << 24) | 0x00FFFFFFU);
    }
}

// Static compositor-only corner underlay buffer (0 bytes of kernel stack;
// all `WindowDrawAllOrdered` calls hold `CompositorLock()`).
constinit RoundedCornerUnderlay g_window_corner_underlay = {};

// Paint one window's chrome with explicit active/hover/body-blur/maximized
// state. `WindowDrawAllOrdered` calls this directly so covered windows cannot
// light up phantom hover washes through translucent glass, unfocused Aurora
// windows soften their titlebar specular per README §2, and maximized Aurora
// windows consistently render crisp square corners (`radius = 0`).
// `blur_body` asks for a frosted glass body on glass themes; without it the
// body is solid `colour_client` on every theme.
void WindowDrawInternal(const WindowChrome& w, bool is_active, bool allow_hover, bool blur_body, bool maximized)
{
    if (w.w == 0 || w.h == 0)
    {
        return;
    }

    const u32 tbh = EffectiveTitleHeight(w);
    const u32 tbh_eff = (tbh > w.h) ? w.h : tbh;

    // ----- Aurora glass chrome (docs/aurora-theme/) -----
    //
    // `window_radius` rounds the window body; `gloss_alpha` drives
    // the title bar's specular ramp; `sheen_alpha` drives the 1-px
    // hairline along the very top edge. All three ride the tactility
    // gate — the flat themes (Amber / HighContrast / Classic /
    // Slate10 / DuetClassic) zero them anyway, but honouring the
    // runtime `tactility off` override keeps the debug workflow
    // producing genuinely flat chrome.
    const Theme& theme = ThemeCurrent();
    const bool glass = ThemeTactilityEffective();
    // Radius is clamped so a small window (or a short title bar)
    // never gets corners that eat more than they round; maximized
    // windows always square off cleanly to fill the work area.
    const u32 radius_cap = ((w.w < w.h ? w.w : w.h) / 4U < tbh_eff / 2U) ? (w.w < w.h ? w.w : w.h) / 4U : tbh_eff / 2U;
    const u32 radius =
        (glass && !maximized) ? ((theme.window_radius < radius_cap) ? theme.window_radius : radius_cap) : 0U;

    const u8 body_alpha = glass ? theme.glass_alpha : 0U;
    const bool body_translucent = body_alpha != 0U && body_alpha != 255U;

    // Aurora title bars are a NEUTRAL glass strip (design §2: specular
    // over `--bg-3 @70%` frosted backdrop), not a per-role hue.
    const u32 title_rgb = body_translucent ? LightenRgb(theme.desktop_bg, 10) : w.colour_title;
    if (w.h > tbh_eff)
    {
        const u32 body_y = w.y + tbh_eff;
        const u32 body_h = w.h - tbh_eff;
        // Glass is for a body nothing paints on (`blur_body`). A window with a
        // content painter gets solid `colour_client`: the painter need not
        // cover the client area, and a body blended without blur shows the
        // sharp text of the window behind between its widgets.
        if (body_translucent && blur_body)
        {
            const u32 argb = (static_cast<u32>(body_alpha) << 24) | (w.colour_client & 0x00FFFFFFU);
            const ThemeId cur_tid = ThemeCurrentId();
            const ShellStyleConfig& sstyle = ShellStyleCurrent();
            const bool aero = IsDuetAeroTheme(cur_tid);
            const bool preblur =
                aero && sstyle.glass_refraction == ShellGlassMode::Preblurred && AuroraWallpaperHasPreblurred();
            const AeroGlassTokens aero_tok = AeroGlassTokensForTheme(cur_tid);
            if (preblur)
            {
                AuroraWallpaperBlitPreblurredGlass(w.x, body_y, w.w, body_h, aero_tok.window_bg_argb,
                                                   aero_tok.glass_alpha);
            }
            else if (aero && sstyle.glass_refraction == ShellGlassMode::Solid)
            {
                FramebufferFillRect(w.x, body_y, w.w, body_h, aero_tok.window_bg_argb & 0x00FFFFFFU);
            }
            else
            {
                // A lightweight 1-pass integer backdrop frost so the
                // translucent client surface reads as frosted glass over
                // wallpaper and lower windows.
                FramebufferApplyBackdropBlur(w.x, body_y, w.w, body_h, 4U, 1U, argb, 0U);
            }
        }
        else
        {
            FramebufferFillRoundRect(w.x, body_y, w.w, body_h, radius, w.colour_client);
            if (radius > 0 && body_h > radius)
            {
                // Square the two corners that abut the title bar.
                FramebufferFillRect(w.x, body_y, w.w, radius, w.colour_client);
            }
        }
    }

    // Title bar — four-stage paint:
    //   1. Aurora frosted backdrop blur + translucent glass tint (or solid
    //      base fill on flat themes).
    //   2. Alpha-blended brighter band over the top half.
    //   3. Aurora specular ramp (full on active windows, softened when
    //      unfocused) terminating cleanly at the vertical midpoint.
    //   4. 1-pixel highlight ridge / sheen hairline along the top.
    const u32 title_top = LightenRgb(title_rgb, 24);
    if (body_translucent)
    {
        // Design §2: frosted backdrop under `--bg-3 @~72%` glass tint so
        // overlapping windows and Aurora wallpaper glows frost softly behind
        // crisp 13-px title typography.
        const u32 title_a = static_cast<u32>(body_alpha) + (255U - body_alpha) / 3U;
        const u32 argb = (title_a << 24) | (title_rgb & 0x00FFFFFFU);
        const ThemeId cur_tid = ThemeCurrentId();
        const ShellStyleConfig& sstyle = ShellStyleCurrent();
        if (IsDuetAeroTheme(cur_tid) && sstyle.glass_refraction == ShellGlassMode::Preblurred &&
            AuroraWallpaperHasPreblurred())
        {
            const AeroGlassTokens aero_tok = AeroGlassTokensForTheme(cur_tid);
            const u32 hdr_rgb = is_active ? aero_tok.titlebar_active_top_rgb : aero_tok.titlebar_inactive_top_rgb;
            AuroraWallpaperBlitPreblurredGlass(w.x, w.y, w.w, tbh_eff, hdr_rgb, static_cast<u8>(title_a));
        }
        else if (IsDuetAeroTheme(cur_tid) && sstyle.glass_refraction == ShellGlassMode::Solid)
        {
            const AeroGlassTokens aero_tok = AeroGlassTokensForTheme(cur_tid);
            const u32 top_c = is_active ? aero_tok.titlebar_active_top_rgb : aero_tok.titlebar_inactive_top_rgb;
            const u32 bot_c = is_active ? aero_tok.titlebar_active_bot_rgb : aero_tok.titlebar_inactive_bot_rgb;
            FramebufferFillRectGradient(w.x, w.y, w.w, tbh_eff, top_c, bot_c);
        }
        else
        {
            FramebufferApplyBackdropBlur(w.x, w.y, w.w, tbh_eff, 5U, 2U, argb, 0U);
        }
    }
    else
    {
        FramebufferFillRoundRect(w.x, w.y, w.w, tbh_eff, radius, title_rgb);
        if (radius > 0 && tbh_eff > radius)
        {
            // Square the two corners that abut the client area.
            FramebufferFillRect(w.x, w.y + tbh_eff - radius, w.w, radius, title_rgb);
        }
    }
    if (tbh_eff > 4)
    {
        const u32 shine_h = tbh_eff / 2;
        const u32 shine_alpha = body_translucent ? (is_active ? 0x34U : 0x18U) : 0xA0U;
        const u32 shine_argb = (shine_alpha << 24) | (title_top & 0x00FFFFFFU);
        // Inset by the radius so the wash never spills into a
        // rounded corner that was deliberately left unpainted.
        const u32 wash_x = w.x + radius;
        const u32 wash_w = (w.w > 2 * radius) ? w.w - 2 * radius : 0;
        FramebufferBlendFill(wash_x, w.y, wash_w, shine_h, shine_argb);

        const u8 raw_gloss = glass ? ThemeIntensityEffective(theme.gloss_alpha) : 0;
        const u8 gloss = is_active ? raw_gloss : static_cast<u8>(raw_gloss / 3U);
        if (gloss > 0 && wash_w > 0)
        {
            PaintTitleSpecular(wash_x, w.y, wash_w, shine_h, gloss);
        }
    }
    if (tbh_eff > 0)
    {
        const ThemeId cur_tid = ThemeCurrentId();
        if (IsDuetAeroTheme(cur_tid))
        {
            const AeroGlassTokens aero_tok = AeroGlassTokensForTheme(cur_tid);
            RenderAeroSpecularTopEdge(w.x, w.y, w.w, radius, is_active ? aero_tok.specular_top_argb : 0x18FFFFFFU);
        }
        else
        {
            const u8 raw_sheen = glass ? ThemeIntensityEffective(theme.sheen_alpha) : 0;
            const u8 sheen = is_active ? raw_sheen : static_cast<u8>(raw_sheen / 2U);
            if (sheen > 0 && w.w > 2 * radius + 8U)
            {
                PaintSheenHairline(w.x + radius, w.y, w.w - 2 * radius, sheen);
            }
            else if (!body_translucent)
            {
                FramebufferFillRect(w.x + 2, w.y + 1, (w.w > 4) ? w.w - 4 : 0, 1, LightenRgb(title_rgb, 56));
            }
        }
    }

    // Outer border — 2-pixel dark frame over the whole window.
    if (radius > 0)
    {
        FramebufferDrawRoundRect(w.x, w.y, w.w, w.h, radius, w.colour_border);
        if (w.w > 2 && w.h > 2)
        {
            FramebufferDrawRoundRect(w.x + 1, w.y + 1, w.w - 2, w.h - 2, radius - 1, w.colour_border);
        }
    }
    else
    {
        FramebufferDrawRect(w.x, w.y, w.w, w.h, w.colour_border, 2);
    }

    // Inner client highlight + title/client divider (suppressed on glass so
    // the Aurora window reads as one continuous frosted surface).
    if (!body_translucent && tbh_eff + 3 <= w.h && w.w > 6)
    {
        FramebufferFillRect(w.x + 3, w.y + tbh_eff + 1, w.w - 6, 1, LightenRgb(w.colour_client, 16));
    }
    if (!body_translucent && tbh_eff + 2 <= w.h)
    {
        FramebufferFillRect(w.x + 2, w.y + tbh_eff, w.w - 4, 1, w.colour_border);
    }

    // Drag affordance — centred 2x3 grip dimples on wide titlebars.
    if (tbh_eff >= 14 && w.w > 240)
    {
        const u32 dot_rgb = body_translucent ? ((ChromeRgbLuma(title_rgb) > 128U) ? DarkenRgb(title_rgb, 48)
                                                                                  : LightenRgb(title_rgb, 64))
                                             : LightenRgb(title_rgb, 64);
        const u32 dimple_cols = 2;
        const u32 dimple_rows = 3;
        const u32 dimple_step = 3;
        const u32 dimple_block_w = dimple_cols * dimple_step;
        const u32 dimple_block_h = dimple_rows * dimple_step;
        const u32 dimple_x0 = w.x + (w.w - dimple_block_w) / 2;
        const u32 dimple_y0 = w.y + (tbh_eff - dimple_block_h) / 2;
        for (u32 row = 0; row < dimple_rows; ++row)
        {
            for (u32 col = 0; col < dimple_cols; ++col)
            {
                FramebufferFillRect(dimple_x0 + col * dimple_step, dimple_y0 + row * dimple_step, 1, 1, dot_rgb);
            }
        }
    }

    // Three title-bar control buttons (min / max / close), laid
    // out right-to-left from the title-bar's right edge via the
    // shared ComputeTitlebarButtonRects helper so paint and hit-test
    // paths can never desync. On Aurora glass, idle buttons stay
    // transparent over the frosted specular titlebar; hover paints
    // a sheer glass highlight wash on min/max and a vivid red wash
    // on close via ComputeAuroraTitlebarButtonVisual.
    {
        const TitlebarButtonRects btns = EffectiveTitlebarButtons(w);
        if (btns.present)
        {
            u32 hover_x = 0;
            u32 hover_y = 0;
            OverlayCursorFor(OverlaySurface::Desktop, &hover_x, &hover_y);
            const u8 eff_hover_lift = glass ? ThemeIntensityEffective(theme.hover_lift_alpha) : 0U;

            auto paint_ctrl_bg = [&](const TitlebarRect& r, const TitlebarButtonVisual& vis)
            {
                if (vis.paint_fill)
                {
                    if (vis.alpha_blend_fill)
                    {
                        FramebufferBlendRoundRect(r.x, r.y, r.w, r.h, vis.hover_radius, vis.fill_color);
                    }
                    else
                    {
                        FramebufferFillRect(r.x, r.y, r.w, r.h, vis.fill_color);
                    }
                }
                if (vis.paint_top_sheen && r.w > 6U && r.h > 4U)
                {
                    FramebufferBlendFill(r.x + 2U, r.y + 1U, r.w - 4U, 1U, 0x48FFFFFFU);
                }
                if (vis.paint_border)
                {
                    FramebufferDrawRect(r.x, r.y, r.w, r.h, w.colour_border, 1);
                }
            };

            const bool min_hot = allow_hover && btns.min.Contains(hover_x, hover_y);
            const bool max_hot = allow_hover && btns.max.Contains(hover_x, hover_y);
            const bool close_hot = allow_hover && btns.close.Contains(hover_x, hover_y);

            const TitlebarButtonVisual min_vis = ComputeAuroraTitlebarButtonVisual(
                TitlebarButtonKind::Minimize, body_translucent, min_hot, title_rgb, w.colour_close_btn, eff_hover_lift);
            const TitlebarButtonVisual max_vis = ComputeAuroraTitlebarButtonVisual(
                TitlebarButtonKind::Maximize, body_translucent, max_hot, title_rgb, w.colour_close_btn, eff_hover_lift);
            const TitlebarButtonVisual close_vis = ComputeAuroraTitlebarButtonVisual(
                TitlebarButtonKind::Close, body_translucent, close_hot, title_rgb, w.colour_close_btn, eff_hover_lift);

            paint_ctrl_bg(btns.min, min_vis);
            paint_ctrl_bg(btns.max, max_vis);
            paint_ctrl_bg(btns.close, close_vis);

            if (IsDuetAeroTheme(ThemeCurrentId()))
            {
                const AeroTitlebarButtonRects aero_btns = ComputeAeroTitlebarButtons(w.x, w.y, w.w, tbh_eff, false);
                if (aero_btns.tab_add_present)
                {
                    const bool add_hot = allow_hover && aero_btns.tab_add.Contains(hover_x, hover_y);
                    const TitlebarButtonVisual add_vis =
                        ComputeAuroraTitlebarButtonVisual(TitlebarButtonKind::Minimize, body_translucent, add_hot,
                                                          title_rgb, w.colour_close_btn, eff_hover_lift);
                    paint_ctrl_bg(aero_btns.tab_add, add_vis);
                    const TitlebarGlyphBox add_g = ComputeTitlebarGlyphBox(aero_btns.tab_add);
                    if (add_g.drawable)
                    {
                        const u32 add_ink = (ChromeRgbLuma(title_rgb) > 128U) ? 0x001E293BU : 0x00CBE7FFU;
                        const u32 cx = aero_btns.tab_add.x + aero_btns.tab_add.w / 2u;
                        const u32 cy = aero_btns.tab_add.y + aero_btns.tab_add.h / 2u;
                        const u32 span = (add_g.w >= 10u) ? 10u : ((add_g.w >= 6u) ? add_g.w : 6u);
                        const u32 hs = span / 2u;
                        FramebufferFillRect(cx - hs, cy, span, 1u, add_ink);
                        FramebufferFillRect(cx, cy - hs, 1u, span, add_ink);
                    }
                }
            }

            const TitlebarGlyphBox min_g = ComputeTitlebarGlyphBox(btns.min);
            if (min_g.drawable)
            {
                // Minimize: a 2-px-thick horizontal bar near the bottom of the box.
                FramebufferFillRect(min_g.x, min_g.y + min_g.h - 2U, min_g.w, 2U, min_vis.glyph_rgb);
            }

            const TitlebarGlyphBox max_g = ComputeTitlebarGlyphBox(btns.max);
            if (max_g.drawable)
            {
                // Maximize / restore: a 1-px outlined square in the centre.
                FramebufferDrawRect(max_g.x, max_g.y, max_g.w, max_g.w, max_vis.glyph_rgb, 1);
            }

            const TitlebarGlyphBox close_g = ComputeTitlebarGlyphBox(btns.close);
            if (close_g.drawable)
            {
                // Close: doubled diagonal X centred inside close.w.
                const i32 cx0 = static_cast<i32>(close_g.x);
                const i32 cy0 = static_cast<i32>(close_g.y);
                const i32 cx1 = static_cast<i32>(close_g.x + close_g.w - 1U);
                const i32 cy1 = static_cast<i32>(close_g.y + close_g.h - 1U);
                FramebufferDrawLine(cx0, cy0, cx1, cy1, close_vis.glyph_rgb);
                FramebufferDrawLine(cx0, cy1, cx1, cy0, close_vis.glyph_rgb);
                FramebufferDrawLine(cx0 + 1, cy0, cx1, cy1 - 1, close_vis.glyph_rgb);
                FramebufferDrawLine(cx0, cy1 - 1, cx1 - 1, cy0, close_vis.glyph_rgb);
            }
        }
    }
}

} // namespace

void WindowDraw(const WindowChrome& w)
{
    WindowDrawInternal(w, /*is_active=*/true, /*allow_hover=*/true, /*blur_body=*/false, /*maximized=*/false);
}

void WindowPaintFocusGlow(u32 x, u32 y, u32 w, u32 h, bool is_pe_window)
{
    if (!ThemeTactilityEffective())
    {
        return;
    }
    const Theme& t = ThemeCurrent();
    if (t.focus_glow_colour == 0U)
    {
        return;
    }
    // Win32-role windows force amber regardless of theme — preserves
    // the dual-accent identity the chrome relies on to tell Win32
    // apps apart from native DuetOS apps at a glance.
    constexpr u32 kAmber = 0x00F5B73AU;
    const u32 colour = is_pe_window ? kAmber : t.focus_glow_colour;
    RenderSoftShadowWithRoundStroke(static_cast<i32>(x), static_cast<i32>(y), w, h, 4U, 120U, colour, colour,
                                    t.window_radius);
}

namespace
{
// Sanitise + bounded-copy an ASCII title into a window's stable
// storage slot. Non-ASCII bytes become '?'. Result is always
// NUL-terminated.
void StoreTitle(RegisteredWindow& w, const char* src)
{
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < kWindowTitleStorage && src[i] != '\0'; ++i)
        {
            const char c = src[i];
            w.mut_title[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
    }
    w.mut_title[i] = '\0';
    w.title = w.mut_title;
}

// Sibling of StoreTitle for the subtitle slot. Empty string is
// the well-defined cleared state — WindowGetSubtitle must
// always return a NUL-terminated pointer for a live window.
void StoreSubtitle(RegisteredWindow& w, const char* src)
{
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < kWindowSubtitleStorage && src[i] != '\0'; ++i)
        {
            const char c = src[i];
            w.mut_subtitle[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
    }
    w.mut_subtitle[i] = '\0';
}
} // namespace

WindowHandle WindowRegister(const WindowChrome& chrome, const char* title)
{
    WindowHandle h = kWindowInvalid;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        RegisteredWindow& candidate = g_windows[i];
        if (candidate.alive || candidate.retired)
        {
            continue;
        }
        if (candidate.generation == kWindowHandleGenerationMask)
        {
            candidate.retired = true;
            continue;
        }
        h = i;
        break;
    }
    if (h == kWindowInvalid)
    {
        if (g_window_count >= kMaxWindows)
        {
            return kWindowInvalid;
        }
        h = g_window_count++;
    }
    RegisteredWindow& window = g_windows[h];
    window.generation = (window.generation == 0) ? 1 : window.generation + 1;
    g_windows[h].chrome = chrome;
    StoreTitle(g_windows[h], title);
    StoreSubtitle(g_windows[h], nullptr);
    g_windows[h].alive = true;
    g_windows[h].visible = true;
    g_windows[h].dirty = false;
    g_windows[h].repaint_period_ticks = 0;
    g_windows[h].repaint_last_tick = 0;
    g_windows[h].opacity = 0xFF;       // fully opaque by default
    g_windows[h].requested_cursor = 0; // CursorShape::Arrow sentinel
    g_windows[h].requested_cursor_set = false;
    g_windows[h].maximized = false;
    g_windows[h].snapped = false;
    g_windows[h].pinned = false;
    g_windows[h].saved_x = 0;
    g_windows[h].saved_y = 0;
    g_windows[h].saved_w = 0;
    g_windows[h].saved_h = 0;
    g_windows[h].anim_active = false;
    g_windows[h].anim_remaining_ticks = 0;
    g_windows[h].anim_total_ticks = 0;
    g_windows[h].anim_ease = 0;
    g_windows[h].anim_post_action = 0;
    g_windows[h].anim_start_x = 0;
    g_windows[h].anim_start_y = 0;
    g_windows[h].anim_start_w = 0;
    g_windows[h].anim_start_h = 0;
    g_windows[h].anim_target_x = 0;
    g_windows[h].anim_target_y = 0;
    g_windows[h].anim_target_w = 0;
    g_windows[h].anim_target_h = 0;
    g_windows[h].owner_pid = 0;
    g_windows[h].owner_tid = 0;
    g_windows[h].parent = kWindowInvalid;
    g_windows[h].retired = false;
    g_windows[h].ring3_generation = false;
    g_windows[h].no_focus_fallback = false;
    g_windows[h].prim_count = 0;
    g_windows[h].blit_pool_used = 0;
    g_windows[h].gdi_version = ++g_gdi_version_seq;
    g_windows[h].clip_count = 0;
    g_windows[h].clip_pool_off = kWinGdiNoOffset;
    g_windows[h].clip_enabled = false;
    EnqueuePresentFreeLocked(g_windows[h].present_pixels);
    g_windows[h].present_pixels = nullptr;
    g_windows[h].present_w = 0;
    g_windows[h].present_h = 0;
    g_windows[h].content_fn = nullptr;
    g_windows[h].content_cookie = nullptr;
    g_windows[h].wheel_fn = nullptr;
    g_windows[h].scrollbar = {};
    g_windows[h].scroll_fn = nullptr;
    for (u32 i = 0; i < kWinLongSlots; ++i)
    {
        g_windows[h].longs[i] = 0;
    }
    g_z_order[g_z_order_count++] = h;
    (void)g_bsp_mgr.SetWindowWorkspace(static_cast<u32>(h), g_bsp_mgr.ActiveWorkspace());
    TaskbarSetWindowAbi(static_cast<u32>(h), ClassifyWindowAbiLocked(h));
    // The latest-registered window lands on top of z-order and
    // is the obvious "just appeared" active choice. Boot-time
    // registration ends with the last window active, which is
    // what every user expects.
    g_active_window = h;
    // Greppable sentinel so spawn/teardown balance is measurable
    // from the serial log (chaos-pe-driver, boot-log-analyze).
    // Emitted for ALL window creates — both native kernel windows
    // (registered here at boot) and Win32 PE windows (routed
    // through DoWinCreate in window_syscall.cpp → WindowRegister).
    {
        using duetos::arch::SerialLineGuard;
        using duetos::arch::SerialWrite;
        using duetos::arch::SerialWriteHex;
        SerialLineGuard guard;
        SerialWrite("[win] create handle=");
        SerialWriteHex(WindowPublicHandle(h));
        SerialWrite(" title=\"");
        duetos::arch::SerialWriteUntrusted(title ? title : "");
        SerialWrite("\"\n");
    }
    const u32 pub_h = WindowPublicHandle(h);
    duetos::i18n::UiNotifyWindowOpened(pub_h, title ? title : "", static_cast<i32>(chrome.x),
                                       static_cast<i32>(chrome.y), static_cast<i32>(chrome.w),
                                       static_cast<i32>(chrome.h), 0u);
    duetos::i18n::UiNotifyWindowFocused(pub_h, static_cast<i32>(chrome.x) + 8, static_cast<i32>(chrome.y) + 32, 16u, 0u,
                                        /*emit_audio_cue_now=*/false);
    return h;
}

void WindowRaise(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    // A hidden window that the user just asked to raise (typically
    // via the Start menu's "open app" path) must come back to the
    // surface, not silently stay hidden. Bringup-time apps land
    // registered + hidden so the boot desktop isn't a stack of
    // overlapping panels; the Start menu's role-raise handler
    // expects WindowRaise to be the single "make it visible and
    // active" entry point.
    g_windows[h].visible = true;
    g_windows[h].no_focus_fallback = false;
    // Activation tracks the raise even when the window is
    // already topmost — a click on the single-window desktop
    // still confirms focus.
    // GAP: a click or Alt+Tab tells neither window (no WM_KILLFOCUS, WM_SETFOCUS or WM_ACTIVATE) -- revisit
    // when a program needs to know; a held key's WM_KEYUP still goes to the window that got the press (WindowHeldKeys).
    g_active_window = h;
    // Find `h` in the z-order, shift everything above it down
    // by one, place `h` at the top. O(count) — fine for tiny
    // counts; a linked list would be overkill at kMaxWindows=40.
    u32 idx = 0;
    for (; idx < g_z_order_count; ++idx)
    {
        if (g_z_order[idx] == h)
        {
            break;
        }
    }
    if (idx == g_z_order_count)
    {
        return; // not in z-order — shouldn't happen for a valid handle
    }
    if (idx + 1 == g_z_order_count)
    {
        // Already topmost in z-order, but if the window was hidden
        // moments ago (set visible above) the compositor still has
        // the wallpaper composited in its rect. Force a re-blit so
        // the freshly-shown window actually paints.
        if (FramebufferAvailable())
        {
            const auto info = FramebufferGet();
            FramebufferInvalidateSnapshot(0, 0, info.width, info.height);
        }
        return;
    }
    for (u32 j = idx; j + 1 < g_z_order_count; ++j)
    {
        g_z_order[j] = g_z_order[j + 1];
    }
    g_z_order[g_z_order_count - 1] = h;

    // Z-order changed — force the next EndCompose to do an unconditional
    // shadow->live blit + snapshot resync over the FULL surface. The
    // diff-scan path normally handles this correctly (DesktopCompose
    // paints the gradient first, which marks damage full-screen, so the
    // EndCompose diff catches every changed pixel between the new
    // composition and the snapshot of what's on screen). But the diff
    // scan is conditional on three invariants holding simultaneously:
    //
    //   1. g_damage covers every pixel that could have changed
    //   2. the snapshot accurately mirrors the LIVE framebuffer
    //   3. no concurrent direct-FB writer raced the compose pass
    //
    // Direct-FB writers (cursor restore/draw, login
    // repaint, any non-compose paint path) routinely break (2)+(3). When
    // a z-order change lands a window's chrome in a region that the
    // snapshot still believes matches LIVE (because the snapshot was
    // synced from a stale shadow during a racy partial paint), the diff
    // scan elides the blit and the formerly-on-top window's pixels
    // persist where the now-on-top window should have painted.
    //
    // Posting the full-screen invalidation rect makes the next
    // EndCompose flush every pixel unconditionally. Cost: ~3 MB
    // shadow->live copy on a 1024x768 surface, which is the same cost
    // we already pay on the FIRST compose after FramebufferInit (the
    // "snapshot not yet valid" full path at framebuffer.cpp:712). On a
    // click-rate workload this fires at most once per click, which is
    // imperceptible. Architectural cost: zero — the invalidation list
    // is the canonical mechanism for "the snapshot may be wrong, please
    // resync this rect" and the cursor / guard-prompt paths already
    // depend on it.
    if (FramebufferAvailable())
    {
        const auto info = FramebufferGet();
        FramebufferInvalidateSnapshot(0, 0, info.width, info.height);
    }
}

WindowHandle WindowActive()
{
    return g_active_window;
}

void WindowRestoreActive(WindowHandle h)
{
    g_active_window = (h == kWindowInvalid || WindowValid(h)) ? h : kWindowInvalid;
}

void WindowDemoteBelowActive(WindowHandle h)
{
    // Fail closed: a refused window goes to the very bottom of z-order and is
    // excluded from every kernel focus fallback. Placing it just beneath the
    // active window would make it the topmost fallback after the user closes or
    // minimizes the window they are typing in.
    if (!WindowValid(h) || h == g_active_window)
        return;
    g_windows[h].no_focus_fallback = true;
    u32 idx_h = g_z_order_count;
    for (u32 i = 0; i < g_z_order_count; ++i)
    {
        if (g_z_order[i] == h)
        {
            idx_h = i;
            break;
        }
    }
    // Index 0 = bottom. Already there (or not in z-order): done.
    if (idx_h == g_z_order_count || idx_h == 0)
        return;
    for (u32 j = idx_h; j > 0; --j)
        g_z_order[j] = g_z_order[j - 1];
    g_z_order[0] = h;
    if (FramebufferAvailable())
    {
        const auto info = FramebufferGet();
        FramebufferInvalidateSnapshot(0, 0, info.width, info.height);
    }
}

void WindowShowNoActivateLocked(WindowHandle h)
{
    if (!WindowValid(h))
        return;
    g_windows[h].visible = true;
    WindowDemoteBelowActive(h);
}

void WindowCycleActive()
{
    // Cycle Alt+Tab through VISIBLE alive windows only. With the
    // "hidden launchers stay registered" model the start menu
    // uses today, including hidden windows here would surface a
    // surprise (Task Manager, Settings, Browser, etc.) on every
    // Alt+Tab even though the user can't see them on the desktop.
    // The taskbar already filters to visible windows; Alt+Tab
    // must agree.
    if (g_z_order_count == 0)
    {
        return;
    }
    // Locate the active window's index in z_order (search from
    // the top since that's where it lives).
    u32 active_idx = g_z_order_count;
    for (u32 i = 0; i < g_z_order_count; ++i)
    {
        if (g_z_order[i] == g_active_window)
        {
            active_idx = i;
            break;
        }
    }
    // Start the search one past the active slot (wrap). Walk up
    // to kMaxWindows steps; bail out if no other visible window
    // is alive.
    const u32 start = (active_idx + 1) % g_z_order_count;
    for (u32 step = 0; step < g_z_order_count; ++step)
    {
        const u32 idx = (start + step) % g_z_order_count;
        const WindowHandle candidate = g_z_order[idx];
        if (candidate != g_active_window && WindowValid(candidate) && g_windows[candidate].visible)
        {
            WindowRaise(candidate);
            return;
        }
    }
}

void WindowMoveTo(WindowHandle h, u32 x, u32 y)
{
    if (!WindowValid(h))
    {
        return;
    }
    // Clamp into the framebuffer extent only when the framebuffer is
    // actually live. Pre-FramebufferInit (early boot, or headless
    // self-tests that move windows before the compositor comes up)
    // info.width/height are zero, which would otherwise force every
    // nonzero (x, y) to clamp back to the origin.
    if (FramebufferAvailable())
    {
        const auto info = FramebufferGet();
        const u32 max_x = (info.width > g_windows[h].chrome.w) ? info.width - g_windows[h].chrome.w : 0;
        const u32 max_y = (info.height > g_windows[h].chrome.h) ? info.height - g_windows[h].chrome.h : 0;
        if (x > max_x)
            x = max_x;
        if (y > max_y)
            y = max_y;
    }
    g_windows[h].chrome.x = x;
    g_windows[h].chrome.y = y;
}

bool WindowGetBounds(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const auto& c = g_windows[h].chrome;
    if (x_out)
        *x_out = c.x;
    if (y_out)
        *y_out = c.y;
    if (w_out)
        *w_out = c.w;
    if (h_out)
        *h_out = c.h;
    return true;
}

bool WindowGetClientRect(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    if (!WindowValid(h))
    {
        return false;
    }
    // Must stay bit-identical to the client rect DesktopCompose hands
    // the content-draw callback, or an app's hit-test drifts off its
    // own paint.
    const auto& c = g_windows[h].chrome;
    const TitlebarRect cr = ComputeWindowClientRect(c.x, c.y, c.w, c.h, EffectiveTitleHeight(c));
    if (x_out)
        *x_out = cr.x;
    if (y_out)
        *y_out = cr.y;
    if (w_out)
        *w_out = cr.w;
    if (h_out)
        *h_out = cr.h;
    return true;
}

void WindowSetColours(WindowHandle h, u32 border_rgb, u32 title_rgb, u32 client_rgb, u32 close_rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    auto& c = g_windows[h].chrome;
    c.colour_border = border_rgb;
    c.colour_title = title_rgb;
    c.colour_client = client_rgb;
    c.colour_close_btn = close_rgb;
}

WindowHandle WindowTopmostAt(u32 x, u32 y)
{
    // Walk top-down so the first match is the visually-topmost
    // window — matches what the user expects from a click.
    for (u32 i = g_z_order_count; i > 0; --i)
    {
        const WindowHandle h = g_z_order[i - 1];
        if (!g_windows[h].alive || !g_windows[h].visible)
            continue;
        if (!BspWindowVisibleOnCurrentWorkspace(h))
            continue;
        if (WindowTabsIsGrouped(static_cast<u32>(h)) && !WindowTabsIsActiveTab(static_cast<u32>(h)))
            continue;
        const auto& c = g_windows[h].chrome;
        if (x >= c.x && x < c.x + c.w && y >= c.y && y < c.y + c.h)
        {
            return h;
        }
    }
    return kWindowInvalid;
}

WindowResizeEdge WindowPointInResizeEdge(WindowHandle h, u32 cx, u32 cy)
{
    if (!WindowValid(h))
        return WindowResizeEdge::None;
    const auto& w = g_windows[h].chrome;
    if (cx + kWindowResizeBorderPx < w.x || cx >= w.x + w.w + kWindowResizeBorderPx)
        return WindowResizeEdge::None;
    if (cy + kWindowResizeBorderPx < w.y || cy >= w.y + w.h + kWindowResizeBorderPx)
        return WindowResizeEdge::None;
    const bool near_top = (cy >= w.y) && (cy < w.y + kWindowResizeBorderPx);
    const bool near_bottom = (cy + kWindowResizeBorderPx >= w.y + w.h) && (cy < w.y + w.h + kWindowResizeBorderPx);
    const bool near_left = (cx >= w.x) && (cx < w.x + kWindowResizeBorderPx);
    const bool near_right = (cx + kWindowResizeBorderPx >= w.x + w.w) && (cx < w.x + w.w + kWindowResizeBorderPx);
    // Corner zones win over edges (a corner is the intersection
    // of two edge bands; the diagonal cursor is more useful than
    // the vertical fallback).
    if (near_top && near_left)
        return WindowResizeEdge::TopLeft;
    if (near_top && near_right)
        return WindowResizeEdge::TopRight;
    if (near_bottom && near_left)
        return WindowResizeEdge::BottomLeft;
    if (near_bottom && near_right)
        return WindowResizeEdge::BottomRight;
    if (near_top)
        return WindowResizeEdge::Top;
    if (near_bottom)
        return WindowResizeEdge::Bottom;
    if (near_left)
        return WindowResizeEdge::Left;
    if (near_right)
        return WindowResizeEdge::Right;
    return WindowResizeEdge::None;
}

void WindowResizeFromEdge(WindowHandle h, WindowResizeEdge edge, u32 anchor_x, u32 anchor_y, u32 anchor_w, u32 anchor_h,
                          i32 dx, i32 dy)
{
    if (!WindowValid(h) || edge == WindowResizeEdge::None)
        return;
    constexpr u32 kMinW = 80;
    constexpr u32 kMinH = 60;
    i64 nx = anchor_x;
    i64 ny = anchor_y;
    i64 nw = anchor_w;
    i64 nh = anchor_h;
    auto apply_left = [&]()
    {
        nx = static_cast<i64>(anchor_x) + dx;
        nw = static_cast<i64>(anchor_w) - dx;
        if (nw < kMinW)
        {
            nx -= (kMinW - nw);
            nw = kMinW;
        }
        if (nx < 0)
        {
            nw += nx;
            nx = 0;
        }
    };
    auto apply_right = [&]()
    {
        nw = static_cast<i64>(anchor_w) + dx;
        if (nw < kMinW)
            nw = kMinW;
    };
    auto apply_top = [&]()
    {
        ny = static_cast<i64>(anchor_y) + dy;
        nh = static_cast<i64>(anchor_h) - dy;
        if (nh < kMinH)
        {
            ny -= (kMinH - nh);
            nh = kMinH;
        }
        if (ny < 0)
        {
            nh += ny;
            ny = 0;
        }
    };
    auto apply_bottom = [&]()
    {
        nh = static_cast<i64>(anchor_h) + dy;
        if (nh < kMinH)
            nh = kMinH;
    };
    switch (edge)
    {
    case WindowResizeEdge::Left:
        apply_left();
        break;
    case WindowResizeEdge::Right:
        apply_right();
        break;
    case WindowResizeEdge::Top:
        apply_top();
        break;
    case WindowResizeEdge::Bottom:
        apply_bottom();
        break;
    case WindowResizeEdge::TopLeft:
        apply_top();
        apply_left();
        break;
    case WindowResizeEdge::TopRight:
        apply_top();
        apply_right();
        break;
    case WindowResizeEdge::BottomLeft:
        apply_bottom();
        apply_left();
        break;
    case WindowResizeEdge::BottomRight:
        apply_bottom();
        apply_right();
        break;
    default:
        return;
    }
    const auto fb_info = FramebufferGet();
    if (nx + nw > fb_info.width)
        nw = fb_info.width - nx;
    if (ny + nh > fb_info.height)
        nh = fb_info.height - ny;
    if (nw < kMinW)
        nw = kMinW;
    if (nh < kMinH)
        nh = kMinH;
    g_windows[h].chrome.x = static_cast<u32>(nx);
    g_windows[h].chrome.y = static_cast<u32>(ny);
    g_windows[h].chrome.w = static_cast<u32>(nw);
    g_windows[h].chrome.h = static_cast<u32>(nh);
    g_windows[h].maximized = false;
    g_windows[h].snapped = false;
}

bool WindowPointInTitle(WindowHandle h, u32 x, u32 y)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const auto& c = g_windows[h].chrome;
    const u32 tbh = EffectiveTitleHeight(c);
    return x >= c.x && x < c.x + c.w && y >= c.y && y < c.y + tbh;
}

bool WindowPointInCloseBox(WindowHandle h, u32 x, u32 y)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const TitlebarButtonRects btns = EffectiveTitlebarButtons(g_windows[h].chrome);
    return btns.present && btns.close.Contains(x, y);
}

bool WindowPointInMaxBox(WindowHandle h, u32 x, u32 y)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const TitlebarButtonRects btns = EffectiveTitlebarButtons(g_windows[h].chrome);
    return btns.present && btns.max.Contains(x, y);
}

bool WindowPointInMinBox(WindowHandle h, u32 x, u32 y)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const TitlebarButtonRects btns = EffectiveTitlebarButtons(g_windows[h].chrome);
    return btns.present && btns.min.Contains(x, y);
}

namespace
{

// Default tween length for chrome-state transitions (min / max /
// restore / snap). 10 ticks @ 100 Hz ≈ 100 ms — perceptible as
// motion, short enough to feel snappy. Centralised so tuning is
// one edit.
constexpr u8 kWindowAnimDefaultTicks = 10;

// Minimize target rect: a small "card" centered on the taskbar
// strip the user would have clicked. Picks a per-window slot
// width so multi-window minimize animations don't visually
// collapse to the same point. The window is restored to its
// pre-anim rect on completion (visibility flips to hidden), so
// this rect is purely the "vanish into the taskbar" cue.
void MinimizeTargetRect(WindowHandle h, u32* tx, u32* ty, u32* tw, u32* th)
{
    const auto info = FramebufferGet();
    const u32 fb_w = info.width ? info.width : 1024u;
    const u32 fb_h = info.height ? info.height : 768u;
    const u32 reserve = TaskbarHeight();
    const u32 taskbar_h = (reserve != 0) ? reserve : 28u;
    // 80 x 24 card centred on the strip the click would land
    // in. `slot_stride` keeps each window's vanish point inside
    // its own visual lane on the taskbar.
    constexpr u32 kCardW = 80u;
    constexpr u32 kCardH = 24u;
    const u32 slot_stride = (kMaxWindows != 0) ? (fb_w / kMaxWindows) : kCardW;
    const u32 slot_centre = (slot_stride * h) + (slot_stride / 2u);
    const u32 card_x = (slot_centre > kCardW / 2u) ? slot_centre - (kCardW / 2u) : 0u;
    const u32 card_y = (fb_h > taskbar_h) ? fb_h - taskbar_h : 0u;
    if (tx)
        *tx = card_x;
    if (ty)
        *ty = card_y;
    if (tw)
        *tw = kCardW;
    if (th)
        *th = kCardH;
}

} // namespace

// Arm a window-rect animation. The animator writes chrome each
// 100 Hz tick from `WindowAnimateStepAll`; the chrome jumps to
// the exact target on the last step. `WindowAnimate` itself does
// NOT touch chrome — flags the caller cares about (maximized /
// visible / focus) are set by the calling op so observers
// (`WindowIsMaximized`, hit-testing) see the new state
// immediately. Skip cases:
//   - invalid handle
//   - identical source / target rect (nothing to animate)
//   - animation already in flight for `h` (don't restart mid-flight)
void WindowAnimate(WindowHandle h, u32 target_x, u32 target_y, u32 target_w, u32 target_h, u32 ticks,
                   WindowAnimEase ease)
{
    if (!WindowValid(h))
        return;
    auto& w = g_windows[h];
    if (w.anim_active)
        return; // in-flight one wins; new request dropped
    const auto& c = w.chrome;
    if (c.x == target_x && c.y == target_y && c.w == target_w && c.h == target_h)
        return; // nothing to animate — already on target
    if (ticks == 0)
    {
        // Zero-tick request degrades to a hard set; preserves the
        // primitive's contract of "after the call the rect is the
        // target" without needing a step pass.
        auto& cm = w.chrome;
        cm.x = target_x;
        cm.y = target_y;
        cm.w = target_w;
        cm.h = target_h;
        return;
    }
    if (ticks > 255u)
        ticks = 255u;
    w.anim_start_x = c.x;
    w.anim_start_y = c.y;
    w.anim_start_w = c.w;
    w.anim_start_h = c.h;
    w.anim_target_x = target_x;
    w.anim_target_y = target_y;
    w.anim_target_w = target_w;
    w.anim_target_h = target_h;
    w.anim_total_ticks = static_cast<u8>(ticks);
    w.anim_remaining_ticks = static_cast<u8>(ticks);
    w.anim_ease = static_cast<u8>(ease);
    w.anim_post_action = 0;
    w.anim_active = true;
    CadenceKickLocked();
}

bool WindowAnimateActive(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].anim_active;
}

namespace
{

// Apply the per-tick interpolation for one armed window. Returns
// true iff the window's chrome was touched this tick (always
// true while `anim_active`). On the final step snaps to the
// exact target rect and runs `anim_post_action`.
//
// Math: `t = (total - remaining) / total` in [0, 1]. For ease-
// out we apply `t' = 1 - (1 - t)^2`. We stay in fixed point
// (multiply by 1024 then divide) to keep the math integer-only —
// freestanding kernel context has no FPU we can lean on.
bool WindowAnimateStepOne(RegisteredWindow& w)
{
    if (!w.anim_active)
        return false;
    // Decrement before computing `t` so the first step lands at
    // remaining = total - 1 (a non-zero `t`) and the last step
    // (remaining = 0) lands exactly on the target.
    if (w.anim_remaining_ticks > 0)
        --w.anim_remaining_ticks;
    if (w.anim_remaining_ticks == 0)
    {
        // Final step — land on the exact target rect to avoid
        // any fixed-point rounding residual.
        w.chrome.x = w.anim_target_x;
        w.chrome.y = w.anim_target_y;
        w.chrome.w = w.anim_target_w;
        w.chrome.h = w.anim_target_h;
        w.anim_active = false;
        // Post-action: minimize rolls back to the snapshot
        // rect + hides; the snapshot is the original pre-anim
        // bounds so a follow-up SW_SHOW lands the user back
        // where they were.
        if (w.anim_post_action == 1)
        {
            w.chrome.x = w.anim_start_x;
            w.chrome.y = w.anim_start_y;
            w.chrome.w = w.anim_start_w;
            w.chrome.h = w.anim_start_h;
            w.visible = false;
            w.anim_post_action = 0;
        }
        return true;
    }
    // Fixed-point interpolation. `t_q10` is t * 1024 in [0, 1024).
    // total >= 1 here because `anim_active && remaining > 0`.
    const u32 total = w.anim_total_ticks;
    const u32 elapsed = total - w.anim_remaining_ticks;
    u32 t_q10 = (elapsed * 1024u) / total;
    if (w.anim_ease == static_cast<u8>(WindowAnimEase::EaseOut))
    {
        // t' = 1 - (1 - t)^2 — quadratic ease-out. Inverse stays
        // in q10; (1 - t)^2 = inv * inv / 1024 keeps the result
        // in q10 too.
        const u32 inv = 1024u - t_q10;
        const u32 inv_sq = (inv * inv) / 1024u;
        t_q10 = 1024u - inv_sq;
    }
    auto lerp_q10 = [](u32 start, u32 target, u32 t) -> u32
    {
        // Sign-aware lerp without floats. Branch on which end
        // is larger so the intermediate subtraction stays u32.
        if (target >= start)
        {
            const u32 delta = target - start;
            return start + (delta * t) / 1024u;
        }
        const u32 delta = start - target;
        return start - (delta * t) / 1024u;
    };
    w.chrome.x = lerp_q10(w.anim_start_x, w.anim_target_x, t_q10);
    w.chrome.y = lerp_q10(w.anim_start_y, w.anim_target_y, t_q10);
    w.chrome.w = lerp_q10(w.anim_start_w, w.anim_target_w, t_q10);
    w.chrome.h = lerp_q10(w.anim_start_h, w.anim_target_h, t_q10);
    return true;
}

} // namespace

bool WindowAnimateStepAll()
{
    bool any_stepped = false;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (!g_windows[i].alive)
            continue;
        if (WindowAnimateStepOne(g_windows[i]))
            any_stepped = true;
    }
    return any_stepped;
}

namespace
{

bool AnyWindowAnimating()
{
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (g_windows[i].alive && g_windows[i].anim_active)
        {
            return true;
        }
    }
    return false;
}

} // namespace

bool WindowAnimateAdvance(u64 now_ticks)
{
    if (!AnyWindowAnimating())
    {
        g_anim_was_running = false;
        return false;
    }
    // One step per elapsed tick: a compose that takes three ticks does not
    // make the tween three times longer. 255 is the longest tween.
    const u32 steps = UiAnimSteps(g_anim_was_running, now_ticks, g_anim_last_tick, 255);
    g_anim_last_tick = now_ticks;
    for (u32 i = 0; i < steps && WindowAnimateStepAll(); ++i)
    {
    }
    // A finished tween resets the anchor, so the next one starts with one step
    // and not with the idle time in between.
    g_anim_was_running = AnyWindowAnimating();
    return true;
}

void WindowMinimize(WindowHandle h)
{
    if (!WindowValid(h))
        return;
    // Already-hidden windows have no rect change to animate;
    // run the original de-activation path so a no-op minimize
    // doesn't leave focus stuck on a hidden window.
    if (!g_windows[h].visible)
        return;
    // Animate from current rect to a small "card" on the
    // taskbar strip. Post-action 1 rolls the chrome rect back
    // to the start bounds and clears `visible` on completion,
    // so the next ShowWindow(SW_SHOW) restores the pre-minimize
    // geometry.
    //
    // If another animation is already in flight for `h` (e.g.
    // user mashed Minimize during the Maximize tween) the new
    // request is dropped per the documented WindowAnimate
    // contract — we still hide-immediately so the user's click
    // isn't lost, and leave the in-flight animation alone (it
    // would just compete with the hide cue otherwise).
    const bool had_anim_in_flight = g_windows[h].anim_active;
    u32 tx = 0, ty = 0, tw = 0, th = 0;
    MinimizeTargetRect(h, &tx, &ty, &tw, &th);
    WindowAnimate(h, tx, ty, tw, th, kWindowAnimDefaultTicks);
    // The animation was armed by US iff there was no in-flight
    // animation at entry AND the call wasn't rejected for an
    // identical rect (anim_active goes true on a successful arm).
    const bool we_armed = !had_anim_in_flight && g_windows[h].anim_active;
    if (we_armed)
    {
        g_windows[h].anim_post_action = 1; // hide-on-complete
    }
    else
    {
        // No new animation: hide immediately so the user's
        // click registers visually even if we couldn't animate.
        g_windows[h].visible = false;
    }
    // Promote the topmost remaining alive+visible window to
    // active so keyboard input flows somewhere — same logic as
    // the pre-animation path, run immediately so input stays
    // responsive while the tween plays out.
    if (g_active_window == h)
    {
        g_active_window = kWindowInvalid;
        for (u32 i = g_z_order_count; i > 0; --i)
        {
            const WindowHandle cand = g_z_order[i - 1];
            if (cand != h && WindowValid(cand) && g_windows[cand].visible && !g_windows[cand].no_focus_fallback)
            {
                g_active_window = cand;
                break;
            }
        }
    }
}

namespace
{

static_assert(static_cast<u8>(SnapZone::None) == static_cast<u8>(SnapTargetZone::None));
static_assert(static_cast<u8>(SnapZone::Maximize) == static_cast<u8>(SnapTargetZone::Maximize));
static_assert(static_cast<u8>(SnapZone::Left) == static_cast<u8>(SnapTargetZone::Left));
static_assert(static_cast<u8>(SnapZone::Right) == static_cast<u8>(SnapTargetZone::Right));
static_assert(static_cast<u8>(SnapZone::TopLeft) == static_cast<u8>(SnapTargetZone::TopLeft));
static_assert(static_cast<u8>(SnapZone::TopRight) == static_cast<u8>(SnapTargetZone::TopRight));
static_assert(static_cast<u8>(SnapZone::BottomLeft) == static_cast<u8>(SnapTargetZone::BottomLeft));
static_assert(static_cast<u8>(SnapZone::BottomRight) == static_cast<u8>(SnapTargetZone::BottomRight));

void FinishNonMinimizeAnimation(RegisteredWindow& w)
{
    if (w.anim_active && w.anim_post_action == 0u)
    {
        w.chrome.x = w.anim_target_x;
        w.chrome.y = w.anim_target_y;
        w.chrome.w = w.anim_target_w;
        w.chrome.h = w.anim_target_h;
        w.anim_active = false;
    }
}

void SnapshotRestorableBoundsIfNormal(RegisteredWindow& w)
{
    if (!w.maximized && !w.snapped && w.chrome.w > 0u && w.chrome.h > 0u)
    {
        w.saved_x = w.chrome.x;
        w.saved_y = w.chrome.y;
        w.saved_w = w.chrome.w;
        w.saved_h = w.chrome.h;
    }
}

// The work area a `fb_w` x `fb_h` screen has under the current theme and
// dock. Takes the size so a mode change can ask about the screen it left.
SnapRect WorkAreaRectFor(u32 fb_w, u32 fb_h)
{
    const u32 top_h = ShellTopStripHeight();
    const bool tb_top = (TaskbarGetDock() == TaskbarDock::Top);
    if (top_h > 0u || (IsDuetAeroTheme(ThemeCurrentId()) && tb_top))
    {
        return ComputeAeroWorkArea(fb_w, fb_h, top_h, TaskbarHeight(), tb_top);
    }
    return ComputeSnapWorkArea(fb_w, fb_h, TaskbarHeight());
}

SnapRect CurrentWorkAreaRect()
{
    const auto info = FramebufferGet();
    return WorkAreaRectFor(info.width, info.height);
}

void WindowSnapToRect(WindowHandle h, const SnapRect& rect)
{
    if (!WindowValid(h) || rect.w == 0u || rect.h == 0u)
    {
        return;
    }
    FinishNonMinimizeAnimation(g_windows[h]);
    SnapshotRestorableBoundsIfNormal(g_windows[h]);
    g_windows[h].maximized = false;
    g_windows[h].snapped = true;
    WindowAnimate(h, rect.x, rect.y, rect.w, rect.h, kWindowAnimDefaultTicks);
}

void WindowSnapToZone(WindowHandle h, SnapTargetZone zone)
{
    if (!WindowValid(h) || zone == SnapTargetZone::None || zone == SnapTargetZone::Maximize)
    {
        return;
    }
    WindowSnapToRect(h, ComputeSnapZoneRect(zone, CurrentWorkAreaRect()));
}

} // namespace

void WindowWorkArea(u32* left, u32* top, u32* right, u32* bottom)
{
    const SnapRect wa = CurrentWorkAreaRect();
    *left = wa.x;
    *top = wa.y;
    *right = wa.x + wa.w;
    *bottom = wa.y + wa.h;
}

void WindowMaximize(WindowHandle h)
{
    if (!WindowValid(h))
        return;
    if (g_windows[h].maximized)
        return; // idempotent — preserve the original snapshot
    FinishNonMinimizeAnimation(g_windows[h]);
    SnapshotRestorableBoundsIfNormal(g_windows[h]);
    const SnapRect wa = CurrentWorkAreaRect();
    // Flag the state-change immediately so observers
    // (`WindowIsMaximized`, the chrome max/restore glyph) see
    // the new state before the tween finishes. The animator
    // walks chrome.x/y/w/h to the target rect over ~100 ms.
    g_windows[h].maximized = true;
    g_windows[h].snapped = false;
    WindowAnimate(h, wa.x, wa.y, wa.w, wa.h, kWindowAnimDefaultTicks);
}

void WindowRestore(WindowHandle h)
{
    if (!WindowValid(h) || (!g_windows[h].maximized && !g_windows[h].snapped))
        return;
    // Flag the state-change first so observers see the restored
    // state immediately; chrome rect tweens to the saved bounds
    // over ~100 ms.
    g_windows[h].maximized = false;
    g_windows[h].snapped = false;
    if (g_windows[h].saved_w == 0u || g_windows[h].saved_h == 0u)
    {
        return;
    }
    FinishNonMinimizeAnimation(g_windows[h]);
    WindowAnimate(h, g_windows[h].saved_x, g_windows[h].saved_y, g_windows[h].saved_w, g_windows[h].saved_h,
                  kWindowAnimDefaultTicks);
}

bool WindowIsMaximized(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].maximized;
}

bool WindowIsSnapped(u32 handle)
{
    return WindowValid(handle) && g_windows[handle].snapped;
}

bool WindowCenterInWorkArea(u32 handle)
{
    if (!WindowValid(handle) || !g_windows[handle].visible || !FramebufferAvailable())
    {
        return false;
    }
    auto& win = g_windows[handle];
    for (u32 step = 0u; step < 32u && win.anim_active && win.anim_post_action == 0u; ++step)
    {
        if (!WindowAnimateStepOne(win))
        {
            break;
        }
    }
    const auto info = FramebufferGet();
    const SnapRect wa = ComputeSnapWorkArea(info.width, info.height, TaskbarHeight());
    const bool use_saved = win.maximized && win.saved_w > 0u && win.saved_h > 0u;
    const u32 target_w = use_saved ? win.saved_w : win.chrome.w;
    const u32 target_h = use_saved ? win.saved_h : win.chrome.h;
    const SnapRect centered = ComputeCenteredWindowRect(wa, target_w, target_h, info.width, info.height);
    win.maximized = false;
    win.snapped = false;
    FinishNonMinimizeAnimation(win);
    WindowAnimate(handle, centered.x, centered.y, centered.w, centered.h, kWindowAnimDefaultTicks);
    return true;
}

void WindowSnapLeft(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::Left);
}

void WindowSnapRight(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::Right);
}

void WindowSnapTop(WindowHandle h)
{
    WindowSnapToRect(h, ComputeSnapTopHalfRect(CurrentWorkAreaRect()));
}

void WindowSnapBottom(WindowHandle h)
{
    WindowSnapToRect(h, ComputeSnapBottomHalfRect(CurrentWorkAreaRect()));
}

// Quarter-screen corner snaps. Same WorkArea reserve as the
// half-snaps; the right / bottom halves pick up the odd
// row / column on odd-sized framebuffers so the four quarters
// tile exactly with no gap.
void WindowSnapTopLeft(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::TopLeft);
}

void WindowSnapTopRight(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::TopRight);
}

void WindowSnapBottomLeft(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::BottomLeft);
}

void WindowSnapBottomRight(WindowHandle h)
{
    WindowSnapToZone(h, SnapTargetZone::BottomRight);
}

// ---------------------------------------------------------------
// Snap-zone hover preview.
//
// `g_snap_preview_zone` stores the currently-armed SnapZone via
// release/acquire atomics so `MouseReaderTask` / `KbdReaderTask` can
// check `SnapPreviewArmed()` cleanly before re-verifying under lock.
// DesktopCompose reads it and paints the frosted-glass preview rect
// between the window layer and taskbar / tooltips.
//
// Hit thresholds (inside WorkArea, see snap_zone_core.h):
//   - Left edge: x <= 12 -> SnapLeft
//   - Right edge: x >= fb_w - 13 -> SnapRight
//   - Top edge: y <= 10 -> Maximize
//   - Corners take precedence for quarter snaps; bare bottom edge
//     stays owned by taskbar drag-snap.
// ---------------------------------------------------------------

namespace
{

constinit u8 g_snap_preview_zone = static_cast<u8>(SnapZone::None);

void SnapZoneRect(SnapZone zone, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    const SnapRect rect = ComputeSnapZoneRect(static_cast<SnapTargetZone>(zone), CurrentWorkAreaRect());
    if (x_out)
        *x_out = rect.x;
    if (y_out)
        *y_out = rect.y;
    if (w_out)
        *w_out = rect.w;
    if (h_out)
        *h_out = rect.h;
}

void InvalidateSnapPreviewArea(SnapZone zone)
{
    if (zone == SnapZone::None || !FramebufferAvailable())
    {
        return;
    }
    const SnapRect target = ComputeSnapZoneRect(static_cast<SnapTargetZone>(zone), CurrentWorkAreaRect());
    const SnapRect vis = ComputeSnapPreviewVisualRect(target, kSnapPreviewInsetPx);
    if (vis.w == 0u || vis.h == 0u)
    {
        return;
    }
    constexpr u32 kShadowPad = 16u;
    const u32 ix = (vis.x > kShadowPad) ? (vis.x - kShadowPad) : 0u;
    const u32 iy = (vis.y > kShadowPad) ? (vis.y - kShadowPad) : 0u;
    FramebufferInvalidateSnapshot(ix, iy, vis.w + kShadowPad * 2u, vis.h + kShadowPad * 2u);
}

// Paint the armed preview as an inset frosted-glass ghost on Aurora
// themes (or translucent accent rect on flat themes).
void SnapPreviewCompose()
{
    const SnapZone armed = SnapPreviewArmed();
    if (armed == SnapZone::None)
        return;
    const SnapRect target = ComputeSnapZoneRect(static_cast<SnapTargetZone>(armed), CurrentWorkAreaRect());
    const SnapRect vis = ComputeSnapPreviewVisualRect(target, kSnapPreviewInsetPx);
    if (vis.w == 0u || vis.h == 0u)
        return;
    const Theme& theme = ThemeCurrent();
    const u32 accent_rgb = theme.taskbar_accent & 0x00FFFFFFu;
    if ((theme.aurora_wallpaper || theme.surface_radius > 0u) && ThemeTactilityEffective())
    {
        const u32 max_rad = ((vis.w < vis.h) ? vis.w : vis.h) / 4u;
        u32 preview_radius = (theme.surface_radius > 0u) ? theme.surface_radius : 8u;
        if (preview_radius > max_rad)
        {
            preview_radius = max_rad;
        }
        const u32 glass_argb = (0x54u << 24) | accent_rgb;
        RenderSoftShadow(static_cast<i32>(vis.x), static_cast<i32>(vis.y), vis.w, vis.h, 14U, 88U, accent_rgb);
        FramebufferApplyBackdropBlur(vis.x, vis.y, vis.w, vis.h, 5U, 2U, glass_argb, preview_radius);
        if (theme.sheen_alpha > 0u && vis.w > preview_radius * 2u + 4u)
        {
            const u32 sheen_argb = (static_cast<u32>(theme.sheen_alpha) << 24) | 0x00FFFFFFu;
            FramebufferBlendRoundRect(vis.x + preview_radius, vis.y + 1u, vis.w - preview_radius * 2u, 1u, 0u,
                                      sheen_argb);
        }
        if (preview_radius > 0u)
        {
            FramebufferDrawRoundRect(vis.x, vis.y, vis.w, vis.h, preview_radius, accent_rgb);
        }
        else
        {
            FramebufferDrawRect(vis.x, vis.y, vis.w, vis.h, accent_rgb, 1u);
        }
        return;
    }

    const u32 argb = (0x40u << 24) | accent_rgb;
    FramebufferBlendFill(vis.x, vis.y, vis.w, vis.h, argb);
    FramebufferDrawRect(vis.x, vis.y, vis.w, vis.h, accent_rgb, 1u);
    if (ThemeTactilityEffective())
    {
        RenderSoftShadow(static_cast<i32>(vis.x), static_cast<i32>(vis.y), vis.w, vis.h, 16U, 100U, accent_rgb);
    }
}

} // namespace

void SnapPreviewArm(SnapZone zone)
{
    const SnapZone prev = static_cast<SnapZone>(__atomic_load_n(&g_snap_preview_zone, __ATOMIC_ACQUIRE));
    if (prev == zone)
    {
        return;
    }
    __atomic_store_n(&g_snap_preview_zone, static_cast<u8>(zone), __ATOMIC_RELEASE);
    InvalidateSnapPreviewArea(prev);
    InvalidateSnapPreviewArea(zone);
}

SnapZone SnapPreviewArmed()
{
    return static_cast<SnapZone>(__atomic_load_n(&g_snap_preview_zone, __ATOMIC_ACQUIRE));
}

void SnapZoneGetRect(SnapZone zone, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    SnapZoneRect(zone, x_out, y_out, w_out, h_out);
}

SnapZone SnapPreviewHitTest(u32 cursor_x, u32 cursor_y)
{
    const auto fb = FramebufferGet();
    if (fb.width == 0 || fb.height == 0)
        return SnapZone::None;
    const SnapRect wa = ComputeSnapWorkArea(fb.width, fb.height, TaskbarHeight());
    return static_cast<SnapZone>(HitTestSnapZone(cursor_x, cursor_y, wa));
}

void WindowSetOpacity(WindowHandle h, u8 opacity)
{
    if (!WindowValid(h))
        return;
    g_windows[h].opacity = opacity;
}

u8 WindowGetOpacity(WindowHandle h)
{
    if (!WindowValid(h))
        return 0xFF;
    return g_windows[h].opacity;
}

void WindowSetPinned(WindowHandle h, bool pinned)
{
    if (!WindowValid(h))
        return;
    g_windows[h].pinned = pinned;
}

bool WindowIsPinned(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].pinned;
}

void WindowClose(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    RegisteredWindow& window = g_windows[h];
    const u32 public_hwnd = WindowPublicHandle(h);
    const u64 owner_pid = window.owner_pid;
    const u64 owner_tid = window.owner_tid;
    const bool notify_message_waiters = owner_pid != 0 && owner_tid != 0 && public_hwnd != 0;

    // Remove every delivery and timer that still names this exact generation
    // before the slot becomes reusable. Thread messages (HWND == 0) remain
    // queued for the owning task.
    if (notify_message_waiters)
    {
        (void)GuiMessagePurgeWindow(owner_pid, owner_tid, public_hwnd);
        // Cancel any in-flight synchronous SendMessage calls targeting this
        // exact HWND generation while CompositorLock serializes Begin().
        // WindowMsgWakeAll() defers the wake until CompositorUnlock().
        GuiSendServiceWakeAction send_wake{};
        (void)GuiSendBrokerGlobal().OnWindowClose(owner_pid, owner_tid, public_hwnd, &send_wake);
        // Purge advances the queue epoch even when no message matched. The
        // wake is published only after every raw reference and owner field
        // below has been invalidated.
    }
    if (owner_pid != 0)
    {
        WindowTimerReap(owner_pid, h);
    }

    // Button owners are raw compositor slots. Purge them while this exact
    // generation is still live so a later ring-3 slot reuse cannot turn an
    // old callback surface into a child of an unrelated window.
    (void)PurgeWidgetsForOwner(h);

    window.alive = false;
    if (window.generation == kWindowHandleGenerationMask || !window.ring3_generation)
    {
        // Generation never wraps. Native callers still retain raw slots, so
        // those generations preserve the old no-reuse lifetime as well.
        window.retired = true;
    }
    // Greppable sentinel so spawn/teardown balance is measurable
    // from the serial log (chaos-pe-driver, boot-log-analyze).
    // Emitted for ALL closes — native teardown via WindowReapForPid
    // and Win32 DestroyWindow via DoWinDestroy.
    {
        using duetos::arch::SerialLineGuard;
        using duetos::arch::SerialWrite;
        using duetos::arch::SerialWriteHex;
        SerialLineGuard guard;
        SerialWrite("[win] destroy handle=");
        SerialWriteHex(public_hwnd);
        SerialWrite("\n");
    }
    // Clear the PE-requested cursor shape so the next-allocated
    // window starting in this slot (if/when dynamic re-use lands)
    // doesn't observe stale state. Cheap, deterministic; the
    // mouse-loop's per-packet hit-test relies on this flag being
    // false-by-default for kernel-owned windows.
    window.requested_cursor_set = false;
    window.requested_cursor = 0;
    EnqueuePresentFreeLocked(window.present_pixels);
    window.present_pixels = nullptr;
    window.present_w = 0;
    window.present_h = 0;
    window.gdi_version = ++g_gdi_version_seq;

    if (g_mouse_capture == h)
    {
        g_mouse_capture = kWindowInvalid;
    }
    if (g_focus_hwnd == h)
    {
        g_focus_hwnd = kWindowInvalid;
    }
    duetos::i18n::UiNotifyWindowClosed(public_hwnd);
    if (!g_tooltip_is_taskbar && g_tooltip_widget != kWidgetInvalid && g_tooltip_widget < g_widget_count &&
        g_widgets[g_tooltip_widget].owner == h)
    {
        g_tooltip_widget = kWidgetInvalid;
    }
    if (g_caret.owner == h)
    {
        g_caret = {};
        g_caret.owner = kWindowInvalid;
    }

    // Raw parent links are compositor-internal. Clear every child link before
    // this raw slot can denote a new generation.
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (g_windows[i].alive && g_windows[i].parent == h)
        {
            g_windows[i].parent = kWindowInvalid;
        }
    }

    // Closed slots must disappear from z-order before reuse, otherwise the
    // same raw slot could appear twice after a generation-bumped register.
    for (u32 i = 0; i < g_z_order_count; ++i)
    {
        if (g_z_order[i] != h)
        {
            continue;
        }
        for (u32 j = i; j + 1 < g_z_order_count; ++j)
        {
            g_z_order[j] = g_z_order[j + 1];
        }
        --g_z_order_count;
        g_z_order[g_z_order_count] = kWindowInvalid;
        break;
    }

    WindowTabsRemoveWindow(static_cast<u32>(h));
    (void)g_bsp_mgr.RemoveWindow(static_cast<u32>(h));
    if (g_snap_popover.open && g_snap_popover.window == h)
    {
        g_snap_popover = {};
    }
    if (g_bsp_mgr.IsAutoBspEnabled())
    {
        DesktopApplyBspTiling();
    }

    if (h < 32)
    {
        g_show_desktop_mask &= ~(1u << h);
    }
    if (g_active_window == h)
    {
        // Promote the next topmost alive window, if any, so
        // activation doesn't dangle on a dead handle.
        g_active_window = kWindowInvalid;
        for (u32 i = g_z_order_count; i > 0; --i)
        {
            const WindowHandle candidate = g_z_order[i - 1];
            if (candidate != h && WindowValid(candidate) && !g_windows[candidate].no_focus_fallback)
            {
                g_active_window = candidate;
                break;
            }
        }
    }
    window.owner_pid = 0;
    window.owner_tid = 0;
    window.parent = kWindowInvalid;
    if (notify_message_waiters)
    {
        // Filtered GetMessage waiters must observe the destroyed generation.
        // This defers to CompositorUnlock when the caller holds that mutex.
        WindowMsgWakeAll();
    }
}

u32 WindowRegistryCount()
{
    return g_window_count;
}

bool WindowIsAlive(WindowHandle h)
{
    return WindowValid(h);
}

const char* WindowTitle(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return nullptr;
    }
    return g_windows[h].title;
}

void WindowSetContentDraw(WindowHandle h, WindowContentFn fn, void* cookie)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].content_fn = fn;
    g_windows[h].content_cookie = cookie;
}

void WindowSetRepaintPeriod(WindowHandle h, u32 period_ms)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].repaint_period_ticks = static_cast<u32>(period_ms / kUiMsPerTick);
    g_windows[h].repaint_last_tick = 0;
}

bool WindowRepaintDue(u64 now_ticks)
{
    // Half a pass of slack: the ui-ticker asks about once a second, and a pass
    // a tick early must not skip a whole period.
    constexpr u64 kSlackTicks = kUiTicksPerSecond / 2;
    bool due = false;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        auto& w = g_windows[i];
        if (!w.alive || !w.visible || w.repaint_period_ticks == 0)
        {
            continue;
        }
        if (now_ticks - w.repaint_last_tick + kSlackTicks > w.repaint_period_ticks)
        {
            w.repaint_last_tick = now_ticks;
            due = true;
        }
    }
    return due;
}

void WindowSetWheelHandler(WindowHandle h, WindowWheelFn fn)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].wheel_fn = fn;
}

void WindowSetScrollbar(WindowHandle h, const WindowScrollbarSurface& s)
{
    if (!WindowValid(h))
        return;
    g_windows[h].scrollbar = s;
}

bool WindowGetScrollbar(WindowHandle h, WindowScrollbarSurface* out)
{
    if (!WindowValid(h) || out == nullptr)
        return false;
    if (!g_windows[h].scrollbar.present)
        return false;
    *out = g_windows[h].scrollbar;
    return true;
}

void WindowSetScrollHandler(WindowHandle h, WindowScrollSetFn fn)
{
    if (!WindowValid(h))
        return;
    g_windows[h].scroll_fn = fn;
}

void WindowDispatchScroll(WindowHandle h, u32 first)
{
    if (!WindowValid(h))
        return;
    if (g_windows[h].scroll_fn != nullptr)
    {
        g_windows[h].scroll_fn(first);
    }
}

void WindowDispatchWheel(WindowHandle h, i32 /*client_x*/, i32 /*client_y*/, i32 dz, u32 screen_x, u32 screen_y,
                         u64 mk_buttons, u8 modifiers)
{
    if (!WindowValid(h) || dz == 0)
    {
        return;
    }
    if (g_windows[h].owner_pid > 0)
    {
        // Win32 contract: high word of wparam is signed delta in
        // multiples of WHEEL_DELTA (120); low word is button mask
        // (MK_LBUTTON / MK_RBUTTON / MK_SHIFT / ...). lParam packs
        // the screen-coord click point: low word = x, high word = y.
        // Modifiers don't go into wparam — Win32 PE apps test
        // GetKeyState themselves.
        constexpr u32 kWmMouseWheel = 0x020A;
        const i32 wheel_delta = dz * 120;
        const u64 wparam = ((static_cast<u64>(static_cast<u16>(static_cast<i16>(wheel_delta))) << 16) & 0xFFFF0000U) |
                           (mk_buttons & 0xFFFFU);
        const u64 lparam = (static_cast<u64>(screen_x & 0xFFFFU)) | ((static_cast<u64>(screen_y & 0xFFFFU)) << 16);
        WindowPostMessage(h, kWmMouseWheel, wparam, lparam);
        return;
    }
    if (g_windows[h].wheel_fn != nullptr)
    {
        g_windows[h].wheel_fn(dz, modifiers);
    }
}

void WindowDrawAllOrdered()
{
    u64 compose_work = kGdiComposeWorkBudget;
    for (u32 i = 0; i < g_z_order_count; ++i)
    {
        const WindowHandle h = g_z_order[i];
        if (!g_windows[h].alive || !g_windows[h].visible)
            continue;
        if (!BspWindowVisibleOnCurrentWorkspace(h))
            continue;
        if (WindowTabsIsGrouped(static_cast<u32>(h)) && !WindowTabsIsActiveTab(static_cast<u32>(h)))
            continue;
        const bool is_active = (h == g_active_window);
        // Use the window's registered title colour when active,
        // a muted global grey otherwise. Copying the chrome
        // struct keeps WindowDraw's signature simple — the
        // alternative (adding an is_active parameter) would
        // ripple through every caller for one bit of state.
        WindowChrome drawn = g_windows[h].chrome;
        if (!is_active)
        {
            drawn.colour_title = kInactiveTitleRgb;
        }
        // Focus-aware drop shadow. Painted BEFORE the chrome so the
        // window covers the inner shadow bands; only the right +
        // bottom fringe shows. The active window gets a deeper /
        // stronger cast so it visibly hovers above the desktop in
        // the macOS / Win11 idiom; inactive windows get a shallow /
        // faint cast so they recede into the surface. Single-window
        // scenes still get the active treatment regardless of the
        // focus state — there's nothing else competing for the eye.
        //
        // When the active theme advertises tactility and the runtime
        // override hasn't disabled it, route through the 9-slice
        // atlas-based RenderSoftShadow (kernel/drivers/video/shadow.h,
        // Task 5 of the chrome-tactility plan) so corners get the
        // quadratic-falloff curve instead of the strip-only fringe
        // FramebufferDropShadow paints. The shallow strip primitive
        // remains the fallback for tactility=off themes (Amber,
        // HighContrast) + the runtime `tactility off` override.
        const Theme& th = ThemeCurrent();
        const ThemeId tid = ThemeCurrentId();
        const bool tactility = ThemeTactilityEffective();
        const bool aurora_glass = (th.glass_alpha != 0U && th.glass_alpha != 255U && tactility);
        const bool aero_theme = IsDuetAeroTheme(tid);
        const AeroGlassTokens aero_tok = AeroGlassTokensForTheme(tid);
        const u32 abi_accent =
            aero_theme
                ? ShellAbiAccentColor(static_cast<ShellAbiKind>(ClassifyWindowAbiLocked(h)), aero_tok.light_surface)
                : ((g_windows[h].owner_pid > 0) ? ((th.accent_peer != 0U) ? th.accent_peer : 0x00FFC046U)
                                                : th.focus_glow_colour);

        // Resolve rounded-corner radius (matched to WindowDrawInternal's clamp)
        // BEFORE shadow/focus-glow paint so shadows hug rounded corners cleanly
        // without sharp square corner artefacts.
        u32 raw_corner_r = 0U;
        if (!g_windows[h].maximized)
        {
            if (th.window_radius > 0U && tactility)
            {
                raw_corner_r = th.window_radius;
            }
            else if (tid == ThemeId::DuetClassic)
            {
                raw_corner_r = 4U;
            }
        }
        const u32 tbh_for_r = EffectiveTitleHeight(drawn);
        const u32 tbh_cap = (tbh_for_r > drawn.h) ? drawn.h : tbh_for_r;
        const u32 min_dim_cap = ((drawn.w < drawn.h) ? drawn.w : drawn.h) / 4U;
        const u32 r_cap = (min_dim_cap < tbh_cap / 2U) ? min_dim_cap : (tbh_cap / 2U);
        const u32 corner_r = (raw_corner_r < r_cap) ? raw_corner_r : r_cap;

        const bool only_window = (g_z_order_count == 1);
        const bool deep_cast = (is_active || only_window);
        u8 atlas_opacity = 0;
        if (tactility)
        {
            atlas_opacity =
                ThemeIntensityEffective(deep_cast ? th.shadow_intensity_active : th.shadow_intensity_inactive);
        }
        if (atlas_opacity > 0)
        {
            if (aero_theme)
            {
                ShadowProfile aero_prof = SelectAeroShadowProfile(is_active, aero_tok.light_surface);
                aero_prof.corner_radius = corner_r;
                RenderShadowProfile(static_cast<i32>(drawn.x), static_cast<i32>(drawn.y), drawn.w, drawn.h, aero_prof,
                                    ThemeIntensityEffective(255U), 0x000000U);
            }
            else
            {
                const u32 radius = deep_cast ? 24U : 16U;
                RenderSoftShadowRounded(static_cast<i32>(drawn.x), static_cast<i32>(drawn.y), drawn.w, drawn.h, radius,
                                        atlas_opacity, 0x000000U, corner_r);
            }
            // Active Aurora window focus halo (teal for native, amber for Win32 PE).
            if (is_active && aurora_glass && abi_accent != 0U)
            {
                const u8 glow_alpha = ThemeIntensityEffective(64U);
                if (glow_alpha > 0U)
                {
                    RenderSoftShadowRounded(static_cast<i32>(drawn.x), static_cast<i32>(drawn.y), drawn.w, drawn.h, 6U,
                                            glow_alpha, abi_accent, corner_r);
                }
            }
        }
        else
        {
            const u32 shadow_depth = deep_cast ? 6U : 2U;
            const u8 shadow_alpha = deep_cast ? 0x88U : 0x30U;
            FramebufferDropShadow(drawn.x, drawn.y, drawn.w, drawn.h, shadow_depth, shadow_alpha);
        }

        // Snapshot the real underlying compose shadow pixels BEFORE chrome
        // and content paint so lower windows, icons, gadgets, and shadows stay
        // intact outside rounded corners instead of replaying bare wallpaper.
        const bool captured_corners = (corner_r > 1U)
                                          ? FramebufferCaptureCornerUnderlay(drawn.x, drawn.y, drawn.w, drawn.h,
                                                                             corner_r, &g_window_corner_underlay)
                                          : false;

        u32 hover_cur_x = 0;
        u32 hover_cur_y = 0;
        OverlayCursorFor(OverlaySurface::Desktop, &hover_cur_x, &hover_cur_y);
        const bool allow_hover = (WindowTopmostAt(hover_cur_x, hover_cur_y) == h);
        const bool blur_body = (g_windows[h].content_fn == nullptr);
        WindowDrawInternal(drawn, is_active, allow_hover, blur_body, g_windows[h].maximized);

        // Title text (or Cross-ABI tab strip when grouped).
        u32 title_pixel_w = 0;
        const u32 ttscale_raw = th.title_text_scale;
        const u32 ttscale = (ttscale_raw == 0) ? 1u : ttscale_raw;
        const ChromeTextRole title_role = (th.font_kind == Theme::FontKind::Bitmap8x8 && ttscale <= 1u)
                                              ? ChromeTextRole::Body
                                              : ChromeTextRole::Title;
        const u32 title_h_px = ChromeTextRoleHeight(title_role);
        const u32 tbh_eff_for_title = EffectiveTitleHeight(drawn);
        const u32 title_y = drawn.y + ((tbh_eff_for_title > title_h_px) ? (tbh_eff_for_title - title_h_px) / 2u : 0u);
        const bool light_aurora = aurora_glass && (ChromeRgbLuma(LightenRgb(th.desktop_bg, 10)) > 128U);
        const bool tab_grouped = WindowTabsIsGrouped(static_cast<u32>(h));
        if (tab_grouped)
        {
            WindowTabsRenderStrip(drawn.x, drawn.y, drawn.w, tbh_eff_for_title, static_cast<u32>(h), is_active,
                                  aero_tok.light_surface);
        }
        else if (g_windows[h].title != nullptr)
        {
            const ChromeTextWeight title_weight = is_active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
            const u32 flat_ink = (ChromeRgbLuma(drawn.colour_title) > 150U) ? 0x00101418u : 0x00FFFFFFu;
            const u32 title_ink = aurora_glass ? (light_aurora ? (is_active ? 0x00111A24u : 0x004B5765u)
                                                               : (is_active ? 0x00EEF3F9u : 0x00A7B3C2u))
                                               : flat_ink;
            ChromeTextDraw(title_role, drawn.x + 8, title_y, g_windows[h].title, title_ink, drawn.colour_title,
                           title_weight);
            title_pixel_w = ChromeTextMeasure(title_role, g_windows[h].title, title_weight);
        }
        // Subtitle slot (Duet-era "context tag"). Painted in a
        // dimmer ink immediately right of the title with a 12-px
        // gap, capped at the close-button's left edge so it never
        // collides with the chrome.
        const char* subtitle = g_windows[h].mut_subtitle;
        if (subtitle != nullptr && subtitle[0] != '\0' && title_pixel_w > 0)
        {
            const TitlebarButtonRects btns_for_sub = EffectiveTitlebarButtons(drawn);
            const u32 close_left = btns_for_sub.present ? btns_for_sub.min.x : drawn.x + drawn.w;
            const u32 sub_x = drawn.x + 8 + title_pixel_w + 12;
            const u32 sep_w = ChromeTextMeasure(ChromeTextRole::Caption, "  ");
            if (sub_x + sep_w + 32u < close_left)
            {
                const u32 dim = LightenRgb(drawn.colour_title, 96);
                const u32 ink = aurora_glass ? (light_aurora ? 0x0068737Fu : 0x008A96A6u)
                                             : PickReadableInk(dim, drawn.colour_title, drawn.colour_title);
                // Greedy fit: extend the clipped buffer one
                // character at a time and stop the moment the
                // measured advance would overrun the close-button
                // edge. Works under both TTF (variable advance)
                // and bitmap (fixed advance).
                const u32 budget = close_left - (sub_x + sep_w);
                char clipped[kWindowSubtitleStorage];
                u32 n = 0;
                while (subtitle[n] != '\0' && n < kWindowSubtitleStorage - 1)
                {
                    clipped[n] = subtitle[n];
                    clipped[n + 1] = '\0';
                    if (ChromeTextMeasure(ChromeTextRole::Caption, clipped) > budget)
                    {
                        // Roll back the last character that
                        // pushed us over the limit.
                        clipped[n] = '\0';
                        break;
                    }
                    ++n;
                }
                if (n > 0)
                {
                    ChromeTextDraw(ChromeTextRole::Caption, sub_x + sep_w, title_y, clipped, ink, drawn.colour_title);
                }
            }
        }
        // Widgets owned by this window — layered on top of the
        // window's chrome, under any windows that stack above.
        for (u32 j = 0; j < g_widget_count; ++j)
        {
            if (g_widgets[j].owner == h)
            {
                PaintButton(g_widgets[j]);
            }
        }
        // Client-area rectangle — primitives + content_fn consume
        // it (origin is just inside the 2-px border, under the
        // title bar).
        const auto& cc = drawn;
        const TitlebarRect client_rect = ComputeWindowClientRect(cc.x, cc.y, cc.w, cc.h, EffectiveTitleHeight(cc));
        const u32 client_x = client_rect.x;
        const u32 client_y = client_rect.y;
        const u32 client_w = client_rect.w;
        const u32 client_h = client_rect.h;

        if (g_windows[h].present_pixels != nullptr && client_w > 0 && client_h > 0)
        {
            const u32 pw = g_windows[h].present_w;
            const u32 ph = g_windows[h].present_h;
            if (CheckedPixelSurfaceBytes(pw, ph, kWinMaxPresentBytes))
            {
                const u32 w_use = (pw > client_w) ? client_w : pw;
                const u32 h_use = (ph > client_h) ? client_h : ph;
                if (w_use > 0 && h_use > 0)
                {
                    FramebufferBlit(client_x, client_y, g_windows[h].present_pixels, w_use, h_use, pw);
                }
            }
        }

        // Replay GDI display list. Ring-3 PEs record primitives via
        // SYS_GDI_* syscalls; the compositor replays them here through
        // the shared rasteriser (win_gdi_raster.h), which clips every
        // pixel to the client rect and the primitive's clip region in
        // i64 geometry with iteration caps, so extreme user coordinates
        // can never trigger signed overflow or compositor spins.
        if (client_w != 0 && client_h != 0)
        {
            FbGdiSink fb_sink{client_x, client_y};
            const u64 window_start = (compose_work < kGdiWindowWorkBudget) ? compose_work : kGdiWindowWorkBudget;
            u64 window_work = window_start;
            for (u32 p = 0; p < g_windows[h].prim_count; ++p)
                ReplayGdiPrim(fb_sink, g_windows[h], g_windows[h].prims[p], client_w, client_h, &window_work);
            compose_work -= window_start - window_work;
        }

        // Dynamic content drawer — runs after chrome + widgets
        // so live text (e.g. task-manager stats) overlays the
        // static client-area fill. Given the client rect so
        // the drawer doesn't need to know about the title bar.
        if (g_windows[h].content_fn != nullptr)
        {
            g_windows[h].content_fn(client_x, client_y, client_w, client_h, g_windows[h].content_cookie);
        }

        // Subtle "out of focus" dim. The Duet spec calls for ~3%
        // dim on unfocused windows; we apply a ~10% (alpha 0x18)
        // overlay over the whole window rect AFTER chrome +
        // widgets + display-list + content_fn. Source colour is
        // the desktop background (captured into
        // `g_compose_desktop_rgb` at the top of DesktopCompose),
        // so the blend washes the window toward the desktop
        // hue — reads as "fading away" rather than the previous
        // path's "darkening toward black", which was a misleading
        // cue on light themes. With slice 1's shadow surface in
        // place this is a real read-modify-write against the
        // in-progress paint, not a read of the live MMIO.
        // Skipped in single-window scenes (every window is
        // "active enough" when there's nothing else to compete
        // with).
        if (!is_active && g_z_order_count > 1)
        {
            const u32 overlay = (0x18u << 24) | (g_compose_desktop_rgb & 0x00FFFFFFu);
            FramebufferBlendFill(g_windows[h].chrome.x, g_windows[h].chrome.y, g_windows[h].chrome.w,
                                 g_windows[h].chrome.h, overlay);
        }
        if (g_windows[h].opacity < 0xFF)
        {
            const u32 overlay_alpha = static_cast<u32>(0xFFu - g_windows[h].opacity);
            const u32 overlay = (overlay_alpha << 24) | (g_compose_desktop_rgb & 0x00FFFFFFu);
            FramebufferBlendFill(g_windows[h].chrome.x, g_windows[h].chrome.y, g_windows[h].chrome.w,
                                 g_windows[h].chrome.h, overlay);
        }

        // Restore the pre-window corner underlay pixels outside the rounded
        // arcs so overlapping lower windows, icons, gadgets, and shadows
        // remain intact (fixing the bare-wallpaper replay GAP), then re-stroke
        // the 1-px rounded outer frame so square content_fn fills never clip
        // the bottom corner curve. Active Aurora windows tint the rim with
        // their dual-ABI focus accent (teal native / amber Win32 PE).
        if (corner_r > 1U)
        {
            if (captured_corners)
            {
                FramebufferRestoreCornerUnderlay(g_window_corner_underlay);
            }
            else if (th.aurora_wallpaper)
            {
                AuroraWallpaperRestoreCorners(drawn.x, drawn.y, drawn.w, drawn.h, corner_r);
            }
            else if (tid == ThemeId::DuetClassic)
            {
                FramebufferPunchCorners(drawn.x, drawn.y, drawn.w, drawn.h, corner_r, g_compose_desktop_rgb);
            }

            const u32 rim_rgb = (is_active && aurora_glass && abi_accent != 0U)
                                    ? BlendOver(drawn.colour_border, abi_accent, 112U)
                                    : drawn.colour_border;
            FramebufferDrawRoundRect(drawn.x, drawn.y, drawn.w, drawn.h, corner_r, rim_rgb);
        }
        if (aero_theme || ShellStyleCurrent().abi_accents_enabled)
        {
            WindowChromeRenderAeroAccent(drawn.x, drawn.y, drawn.w, tbh_eff_for_title, ClassifyWindowAbiLocked(h),
                                         is_active, aero_tok.light_surface);
        }
    }
}

void CompositorLock()
{
    duetos::sched::MutexLock(&g_compositor_mutex);
    duetos::i18n::UiEnterAudioCueDefer();
}

bool CompositorTryLock()
{
    if (!duetos::sched::MutexTryLock(&g_compositor_mutex))
    {
        return false;
    }
    duetos::i18n::UiEnterAudioCueDefer();
    return true;
}

bool CompositorHeldByCurrentTask()
{
    const duetos::sched::Task* current = duetos::sched::CurrentTask();
    return current != nullptr && __atomic_load_n(&g_compositor_mutex.owner, __ATOMIC_RELAXED) == current;
}

void CompositorUnlockOnly()
{
    duetos::i18n::UiLeaveAudioCueDefer();
    duetos::sched::MutexUnlock(&g_compositor_mutex);
}

void CompositorUnlock()
{
    const bool wake_messages = g_msg_wake_pending;
    g_msg_wake_pending = false;
    const bool wake_cadence = g_cadence_kick_pending;
    g_cadence_kick_pending = false;
    void* to_free[kMaxPendingPresentFrees] = {};
    const u32 free_count = g_pending_present_free_count;
    for (u32 i = 0; i < free_count; ++i)
    {
        to_free[i] = g_pending_present_free[i];
        g_pending_present_free[i] = nullptr;
    }
    g_pending_present_free_count = 0;
    CompositorUnlockOnly();
    for (u32 i = 0; i < free_count; ++i)
    {
        duetos::mm::KFree(to_free[i]);
    }
    if (wake_messages)
    {
        WakeWindowMsgWaitersNow();
    }
    if (wake_cadence)
    {
        __atomic_fetch_add(&g_cadence_sequence, 1, __ATOMIC_RELEASE);
        WakeWaitersNow(&g_cadence_wq);
    }
    if (duetos::i18n::UiHasPendingAudioCue())
    {
        (void)duetos::i18n::UiFlushPendingAudioCues();
    }
}

u32* WindowSwapPresentBuffer(WindowHandle h, u32* new_pixels, u32 src_w, u32 src_h, u32* old_w_out, u32* old_h_out)
{
    if (old_w_out != nullptr)
        *old_w_out = 0;
    if (old_h_out != nullptr)
        *old_h_out = 0;
    if (!WindowValid(h) || new_pixels == nullptr || !CheckedPixelSurfaceBytes(src_w, src_h, kWinMaxPresentBytes))
    {
        return new_pixels;
    }
    RegisteredWindow& w = g_windows[h];
    u32* old_pixels = w.present_pixels;
    if (old_w_out != nullptr)
        *old_w_out = w.present_w;
    if (old_h_out != nullptr)
        *old_h_out = w.present_h;
    w.present_pixels = new_pixels;
    w.present_w = src_w;
    w.present_h = src_h;
    w.gdi_version = ++g_gdi_version_seq;
    return old_pixels;
}

bool DesktopOwnsScreen()
{
    if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
    {
        return false;
    }
    return !duetos::security::GuardPromptOwnsScreen() && !duetos::security::SecureAttentionScreenActive() &&
           !duetos::security::BrokerPromptActive() && g_display_mode != DisplayMode::Tty;
}

namespace
{

// Where the caret is drawn now, clipped to its owner's client rect so an app
// cannot paint over the taskbar, a dialog or another window. False when no
// caret is live: the caret is one Win32-owned global, and it belongs to a
// visible, active window. Without that test a process that died without
// DestroyCaret would leave a '|' blinking on the desktop.
bool CaretLiveRect(u32* x, u32* y, u32* w, u32* h)
{
    if (!g_caret.visible || !g_caret.shown || g_caret.w == 0 || g_caret.h == 0 || !WindowValid(g_caret.owner) ||
        !g_windows[g_caret.owner].visible || g_caret.owner != g_active_window)
    {
        return false;
    }
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    return WindowGetClientRect(g_caret.owner, &cx, &cy, &cw, &ch) &&
           ClipRectToBoundsU32(cx, cy, cw, ch, g_caret.x, g_caret.y, g_caret.w, g_caret.h, x, y, w, h);
}

// Compose-time caret paint. Saves the pixels below it so that a flip between
// composes can touch the caret alone.
void CaretComposePaint()
{
    const bool was_valid = g_caret_paint.valid;
    CaretPaint p{};
    p.valid = CaretLiveRect(&p.x, &p.y, &p.w, &p.h);
    if (p.valid)
    {
        p.direct = p.w <= kCaretUnderlayMaxPixels && p.h <= kCaretUnderlayMaxPixels / p.w;
        for (u32 i = 0; p.direct && i < p.w * p.h; ++i)
        {
            g_caret_underlay[i] = FramebufferReadComposePixel(p.x + i % p.w, p.y + i / p.w);
        }
        p.on = CaretBlinkVisibleAt(sched::SchedNowTicks() * kUiMsPerTick, g_caret_phase_start_ms, g_caret_blink_ms);
        if (p.on)
        {
            FramebufferFillRect(p.x, p.y, p.w, p.h, kCaretRgb);
        }
        if (!was_valid)
        {
            CadenceKickLocked(); // a caret came alive: schedule its first flip
        }
    }
    g_caret_paint = p;
}

// Every overlay is painted after the caret. If one of them covers it, a direct
// flip would draw through it. The pixels alone do not tell: a black panel looks
// like the caret.
void CaretComposeCheckCovered()
{
    const CaretPaint& p = g_caret_paint;
    constexpr u32 kStep = 16; // no overlay is smaller
    for (u32 y = 0; p.valid && p.direct && y < p.h + kStep - 1; y += kStep)
    {
        for (u32 x = 0; x < p.w + kStep - 1; x += kStep)
        {
            const u32 at_x = p.x + (x < p.w ? x : p.w - 1);
            const u32 at_y = p.y + (y < p.h ? y : p.h - 1);
            if (OverlaySurfaceAt(at_x, at_y) != OverlaySurface::Desktop)
            {
                g_caret_paint.direct = false;
            }
        }
    }
    for (u32 i = 0; p.valid && p.direct && i < p.w * p.h; ++i)
    {
        const u32 want = p.on ? kCaretRgb : g_caret_underlay[i];
        if (((FramebufferReadComposePixel(p.x + i % p.w, p.y + i / p.w) ^ want) & 0x00FFFFFFU) != 0)
        {
            g_caret_paint.direct = false;
        }
    }
}

// Flip the caret on the live surface without a compose. False when the mouse
// pointer is over it: its sprite holds a copy of these pixels.
bool CaretFlipDirect(bool on)
{
    CaretPaint& p = g_caret_paint;
    u32 mx = 0, my = 0;
    CursorPosition(&mx, &my);
    constexpr u32 kPointerReach = 24; // sprite 12x20 plus any hotspot inside it
    if (mx + kPointerReach >= p.x && mx <= p.x + p.w + kPointerReach && my + kPointerReach >= p.y &&
        my <= p.y + p.h + kPointerReach)
    {
        return false;
    }
    for (u32 i = 0; i < p.w * p.h; ++i)
    {
        FramebufferPutPixel(p.x + i % p.w, p.y + i / p.w, on ? kCaretRgb : g_caret_underlay[i]);
    }
    p.on = on;
    // Direct-to-live write: the next compose must not trust its snapshot here.
    FramebufferInvalidateSnapshot(p.x, p.y, p.w, p.h);
    FramebufferPresent();
    return true;
}

bool QuakeShellAnimating()
{
    const u8 progress = QuakeShellAnimProgress();
    return QuakeShellIsTargetOpen() ? progress < 255u : progress > 0u;
}

// The quake console slides one step per elapsed tick, whoever composes.
void QuakeShellAdvance(u64 now_ticks)
{
    const bool animating = QuakeShellAnimating();
    if (animating)
    {
        const u32 steps = UiAnimSteps(g_quake_was_animating, now_ticks, g_quake_last_tick, 255);
        for (u32 i = 0; i < steps && QuakeShellAnimating(); ++i)
        {
            (void)QuakeShellStepAnim();
        }
        g_quake_last_tick = now_ticks;
        if (!g_quake_was_animating)
        {
            CadenceKickLocked(); // win-timer composes the rest of the slide
        }
    }
    g_quake_was_animating = animating && QuakeShellAnimating();
}

} // namespace

void DesktopCompose(u32 desktop_rgb, const char* banner)
{
    // The image guard's prompt owns the screen while it is up, and paints
    // itself here (security/guard_prompt_screen.h).
    if (duetos::security::GuardPromptComposeGate())
    {
        return;
    }

    // Pass B fix — login gate owns the framebuffer in Gui mode.
    // Compose-paths reaching here while the gate is up would paint
    // the desktop chrome (taskbar, windows, banner) over the login
    // card, defeating both the visual continuity AND the security
    // boundary (a visible window can be clicked through any path
    // that doesn't go through the mouse-reader gate). Short-circuit
    // to a LoginRepaint so the login surface is refreshed instead.
    // Mirrors the TTY-mode short-circuit below.
    if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
    {
        duetos::core::LoginRepaint();
        return;
    }

    // Secure Attention screen (Ctrl+Alt+Del) owns the framebuffer while up:
    // no window, taskbar or full-screen surface is composed over it. Repaint
    // it from its owner's state instead (security/secure_attention.h).
    if (duetos::security::SecureAttentionScreenActive())
    {
        duetos::security::SecureAttentionRepaint();
        return;
    }

    // The elevation prompt's panel has the screen: nothing is composed over
    // it, and it is painted again in case the screen moved to a surface that
    // has no frame yet. Its owner composes the desktop when it is done. (Moved
    // onto the secure screen, it is repainted above.)
    if (duetos::security::BrokerPromptActive())
    {
        duetos::security::BrokerPromptRepaint();
        return;
    }

    if (g_display_mode == DisplayMode::Tty)
    {
        // TTY mode: fullscreen console, no windows / cursor /
        // taskbar. Black background so the green-on-dark console
        // reads like a Linux VT. The caller is responsible for
        // re-anchoring the console (ConsoleSetOrigin to (0, 0)
        // or similar) before switching modes.
        // A composed frame, so the next desktop frame knows which
        // pixels are the console's and paints all of them over.
        FramebufferBeginCompose();
        FramebufferClear(0x00000000);
        ConsoleRedraw();
        FramebufferEndCompose();
        // Push the freshly-painted console to the active backend
        // (virtio-gpu flush). Without this the host display stays
        // at whatever the GPU init painted and the user never
        // sees the TTY-mode console.
        FramebufferPresent();
        return;
    }

    // Desktop paint stack (bottom to top):
    //   1. Desktop gradient fill
    //   2. Theme wallpaper (e.g. duet-arcs on the Duet theme)
    //   3. Framebuffer console (under windows — windows dragged
    //      over the console occlude it, which restores on next
    //      compose — standard z-order feel)
    //   4. Windows in z-order + their owned widgets
    //      (each inactive window gets a 10% dim overlay)
    //   5. Freestanding widgets (float on top of windows for v0)
    //   6. Banner (desktop-level label)
    //   7. The bars, then every overlay, in the order of
    //      overlay_surfaces.h. That list also decides who gets the
    //      pointer and the keys: a surface painted here after the
    //      windows has to be in it, at the same place
    //      (tools/test/test-overlay-paint-order-contract.py).
    // The pointer goes on top of all this: CursorOverlayInCompose puts
    // it into the frame at the end, so callers need no CursorHide /
    // CursorShow. Hiding it first shows a frame without a pointer.
    //
    // Desktop fill: a subtle vertical gradient from a slightly-
    // lifted shade of the theme's `desktop_bg` at the top to a
    // slightly darker shade at the bottom. Reads as ambient
    // depth without competing with window chrome for attention.
    // A pure black `desktop_rgb` (used by the login / TTY-flip
    // paint) skips the gradient since lighten / darken on 0
    // produces a flat result anyway — the resulting solid
    // FramebufferClear is faster.
    // Publish the desktop-fill colour for the chrome path's
    // rounded-corner punch (Duet theme). Set unconditionally —
    // black-screen modes (login, TTY-flip) get a 0 punch which
    // is still a sensible "behind the chrome" fallback.
    g_compose_desktop_rgb = desktop_rgb;
    if (g_cadence_desktop_hidden)
    {
        g_cadence_desktop_hidden = false;
        CadenceKickLocked();
    }

    // Redirect this whole pass into the offscreen shadow surface so
    // alpha-blend primitives composite against the in-progress frame
    // (slice 1 of the rasterizer / compositor / shell plan). If the
    // shadow allocator is unavailable, BeginCompose silently leaves
    // the writes targeting the live framebuffer — the rest of the
    // function is unchanged either way.
    FramebufferBeginCompose();

    if (desktop_rgb == 0)
    {
        FramebufferClear(0);
    }
    else
    {
        const auto info = FramebufferGet();
        // The Aurora backdrop blits every pixel of the framebuffer, so
        // the base gradient underneath it would be pure wasted work —
        // a full-screen fill is ~800 k stores per compose.
        if (!ThemeCurrent().aurora_wallpaper)
        {
            const u32 top = LightenRgb(desktop_rgb, 18);
            const u32 bot = DarkenRgb(desktop_rgb, 22);
            FramebufferFillRectGradient(0, 0, info.width, info.height, top, bot);
        }
        // Theme-dispatched wallpaper layer (duet-arcs on the
        // Duet theme; no-op on the other three for now).
        WallpaperPaint(desktop_rgb);
    }
    ConsoleRedraw();
    // Desktop icons and gadgets sit on the wallpaper, beneath the window
    // list, so an open window correctly occludes them.
    DesktopIconsPaint();
    DesktopGadgetsPaint();
    QuakeShellAdvance(sched::SchedNowTicks());
    TopStripSetActiveWorkspace(g_bsp_mgr.ActiveWorkspace());
    TopStripSetTilingMode(g_bsp_mgr.IsAutoBspEnabled());
    if (g_active_window != kWindowInvalid && WindowValid(g_active_window))
    {
        TopStripSetActiveWindow(g_windows[g_active_window].title, ClassifyWindowAbiLocked(g_active_window));
    }
    else
    {
        TopStripSetActiveWindow("Desktop", static_cast<u8>(ShellAbiKind::Duet));
    }
    WindowDrawAllOrdered();
    // Caret - part of its window, so painted before the first overlay: a
    // program chooses its place and size, and over a dialog it could black
    // out the question or a button's label. Its blink between composes is
    // WindowCaretTick.
    CaretComposePaint();
    for (u32 i = 0; i < g_widget_count; ++i)
    {
        if (g_widgets[i].owner == kWindowInvalid)
        {
            PaintButton(g_widgets[i]);
        }
    }
    if (banner != nullptr)
    {
        // 1-pixel offset shadow behind the banner so the white
        // ink reads on every theme's gradient bg without a hard
        // background-fill rectangle. The shadow is painted with
        // each glyph's bg = desktop_rgb (matches the gradient
        // closely enough that the shadow doesn't show up as a
        // smear) while the foreground is pure white.
        // Pass C: route through ChromeTextDraw(Title) so the
        // banner picks up the active theme's typography (TTF on
        // Duet, scaled bitmap on classic / 90s themes). The
        // Title role already absorbs the previous "2x on big-
        // title themes vs 1x on compact" split — its pixel
        // height is set per role, not per call site.
        ChromeTextDraw(ChromeTextRole::Title, 17, 9, banner, 0x00000000, desktop_rgb, ChromeTextWeight::Bold);
        ChromeTextDraw(ChromeTextRole::Title, 16, 8, banner, 0x00FFFFFF, desktop_rgb, ChromeTextWeight::Bold);
    }
    // Snap-zone hover preview — translucent target rect painted
    // after every window so the preview lays on top of normal
    // chrome but under taskbar / menus / dialogs (the user is
    // looking at the desktop snap target, not staring at a
    // covered taskbar). No-op when no zone is armed.
    SnapPreviewCompose();
    if (g_snap_popover.open)
    {
        const AeroGlassTokens pop_tok = AeroGlassTokensForTheme(ThemeCurrentId());
        SnapGridRenderPopover(g_snap_popover.btn_x, g_snap_popover.btn_y, g_snap_popover.btn_w, g_snap_popover.btn_h,
                              g_snap_popover.hover_cell, pop_tok.light_surface);
    }
    TopStripRedraw();
    TaskbarRedraw();
    TopStripMenuRedraw();
    if (AeroStartMenuIsOpen())
    {
        AeroStartMenuRedraw();
    }
    MenuRedraw();
    CalendarRedraw();
    NetPanelRedraw();
    VolumeFlyoutRedraw();
    TrayFlyoutRedraw();
    QuakeShellRedraw();
    NotifyRedraw();
    MagnifierRedraw();
    // The on-screen keyboard is how a desk without a hardware keyboard
    // answers a modal dialog, and it takes presses while one is up
    // (overlay_order.h). What can be pressed is not dimmed: with a dialog
    // up it is painted over the dialog's dim layer and under the box.
    const bool osk_over_scrim = DialogIsActive();
    if (!osk_over_scrim)
    {
        OskPaint();
    }
    // DnD ghost — paints just below the cursor during an
    // active drag. Sits under the tooltip + dialogs so a
    // hovered tooltip / open dialog doesn't get visually
    // occluded by a stale ghost.
    DndCompose();
    // Tooltip — over chrome, under modal dialogs.
    WidgetTooltipRender();
    // Modal dialog (MessageBox / InputBox) — drawn AFTER every
    // other surface so the panel + dim overlay land on top of
    // windows, taskbar, menus, notifications. Only the IME / narrator
    // overlays and the pointer come after it.
    DialogComposeScrim();
    if (osk_over_scrim)
    {
        OskPaint();
    }
    DialogComposeBox();
    {
        const auto fb = FramebufferGet();
        (void)duetos::i18n::UiRenderCachedImeOverlay(fb.width, fb.height);
        // Narrator caption strip: sits just above whatever is docked at the
        // bottom edge - the OSK when it is up (an a11y user may have both),
        // else the taskbar unless that is docked at the top.
        u32 caption_reserve = (TaskbarGetDock() == TaskbarDock::Top) ? 0u : TaskbarHeight();
        const OskRect osk_panel = OskPanelRect();
        if (!osk_panel.IsEmpty() && osk_panel.y < fb.height && fb.height - osk_panel.y > caption_reserve)
        {
            caption_reserve = fb.height - osk_panel.y;
        }
        // Before the caption, so that this frame already shows the new one.
        duetos::i18n::UiNoteActiveWindow(WindowValid(g_active_window) ? WindowPublicHandle(g_active_window) : 0u);
        (void)duetos::i18n::UiRenderNarrationCaption(fb.width, fb.height, caption_reserve);
    }
    CaretComposeCheckCovered();
    // Overlay the cursor sprite into the offscreen compose buffer
    // BEFORE EndCompose blits. The blit then publishes cursor pixels
    // atomically with the rest of the composed frame. Combined with
    // FramebufferInvalidateSnapshot calls in cursor.cpp's DrawAt /
    // RestoreAt (which force-blit cursor's prior positions to wipe
    // residual pixels from live FB), this eliminates the cursor
    // flash entirely without ghosts or trails.
    CursorOverlayInCompose();

    // Flush the shadow surface to the live framebuffer (no-op if
    // BeginCompose fell back to direct mode).
    FramebufferEndCompose();

    // Present the freshly-composed frame. For in-place framebuffers
    // (firmware handoff, Bochs VBE) this is a no-op. For
    // virtio-gpu-backed framebuffers the hook runs
    // TRANSFER_TO_HOST_2D + RESOURCE_FLUSH so the host composites
    // our guest pixels onto the actual display surface.
    FramebufferPresent();
}

DisplayMode GetDisplayMode()
{
    return g_display_mode;
}

void SetDisplayMode(DisplayMode mode)
{
    // Text mode is the console, so it paints there, also when the desktop
    // keeps it hidden behind the wallpaper (the default).
    ConsoleSetTextMode(mode == DisplayMode::Tty);
    g_display_mode = mode;
}

u32 WidgetRouteMouse(u32 cursor_x, u32 cursor_y, u8 button_mask)
{
    const bool left_down = (button_mask & drivers::input::kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    // Visual state transitions only happen on button edges; pure
    // motion over a widget doesn't repaint (no hover state yet).
    // This keeps redraws cheap and avoids flicker when dragging
    // the cursor across the widget with no button held.
    if (!press_edge && !release_edge)
    {
        return kWidgetInvalid;
    }

    for (u32 i = 0; i < g_widget_count; ++i)
    {
        ButtonWidget& b = g_widgets[i];
        if (press_edge && PointInButton(b, cursor_x, cursor_y) && !b.pressed)
        {
            b.pressed = true;
            CursorHide();
            PaintButton(b);
            CursorShow();
            return b.id;
        }
        if (release_edge && b.pressed)
        {
            // Release always clears the pressed visual, even if
            // the cursor has moved off the widget since press —
            // matches standard button semantics. A future
            // "cancellable drag" widget would diverge here.
            b.pressed = false;
            CursorHide();
            PaintButton(b);
            CursorShow();
            return b.id;
        }
    }
    return kWidgetInvalid;
}

// --- Task ownership / message queue / display list ---------------

bool WindowSetOwner(WindowHandle h, u64 pid, u64 tid)
{
    if (!WindowValid(h) || pid == 0 || tid == 0)
    {
        return false;
    }
    // Mark the intended generation reusable BEFORE quota/queue checks so
    // DoWinCreate's cleanup WindowClose never retires/burns a compositor slot.
    g_windows[h].ring3_generation = true;

    // Enforce per-process window quota and reserve slots for kernel apps /
    // debugger / dialogs so userland cannot exhaust kMaxWindows.
    u32 owned_by_pid = 0;
    u32 occupied_slots = 0;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (g_windows[i].alive || g_windows[i].retired)
        {
            ++occupied_slots;
        }
        if (i != h && g_windows[i].alive && g_windows[i].owner_pid == pid)
        {
            ++owned_by_pid;
        }
    }
    if (owned_by_pid >= kMaxWindowsPerProcess || occupied_slots > (kMaxWindows - kReservedKernelWindowSlots))
    {
        return false;
    }

    if (!GuiMessageEnsureQueue(pid, tid))
    {
        return false;
    }
    g_windows[h].owner_pid = pid;
    g_windows[h].owner_tid = tid;
    return true;
}

u64 WindowOwnerPid(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return 0;
    }
    return g_windows[h].owner_pid;
}

u64 WindowOwnerTid(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return 0;
    }
    return g_windows[h].owner_tid;
}

bool WindowOwnedByProcess(WindowHandle h, u64 pid)
{
    return pid != 0 && WindowValid(h) && g_windows[h].owner_pid == pid;
}

bool WindowPostMessage(WindowHandle h, u32 message, u64 wparam, u64 lparam)
{
    if (!WindowValid(h))
    {
        return false;
    }
    const RegisteredWindow& window = g_windows[h];
    const u32 public_hwnd = WindowPublicHandle(h);
    if (window.owner_pid == 0 || window.owner_tid == 0 || public_hwnd == 0)
    {
        return false;
    }
    const WindowMsg queued{public_hwnd, message, wparam, lparam};
    const bool posted = GuiMessagePost(window.owner_pid, window.owner_tid, queued);
    if (posted)
    {
        WindowMsgWakeAll();
    }
    return posted;
}

bool WindowPostThreadMessage(u64 pid, u64 tid, u32 message, u64 wparam, u64 lparam)
{
    const WindowMsg queued{0, message, wparam, lparam};
    const bool posted = GuiMessagePost(pid, tid, queued);
    if (posted)
    {
        WindowMsgWakeAll();
    }
    return posted;
}

u32 WindowReapByTask(u64 pid, u64 tid)
{
    if (pid == 0 || tid == 0)
    {
        return 0;
    }

    CompositorLock();
    u32 reaped = 0;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (g_windows[i].alive && g_windows[i].owner_pid == pid && g_windows[i].owner_tid == tid)
        {
            WindowClose(static_cast<WindowHandle>(i));
            ++reaped;
        }
    }
    WindowThreadTimerReap(pid, tid);
    (void)GuiMessageReapTask(pid, tid);
    {
        GuiSendServiceWakeAction send_wake{};
        (void)GuiSendBrokerGlobal().OnTaskReap(pid, tid, &send_wake);
    }
    // Reaping an active-but-empty queue is still a Gone transition.
    WindowMsgWakeAll();
    if (reaped > 0)
    {
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
    }
    CompositorUnlock();
    return reaped;
}

u32 WindowReapByOwner(u64 pid)
{
    if (pid == 0)
    {
        return 0; // refuse to reap kernel-owned windows
    }
    u32 reaped = 0;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (g_windows[i].alive && g_windows[i].owner_pid == pid)
        {
            WindowClose(static_cast<WindowHandle>(i));
            ++reaped;
        }
    }
    WindowThreadTimerReap(pid, 0);
    (void)GuiMessageReapProcess(pid);
    {
        GuiSendServiceWakeAction send_wake{};
        (void)GuiSendBrokerGlobal().OnProcessReap(pid, &send_wake);
    }
    // A process going away could have been holding a pump open
    // in a sibling thread. Wake any GetMessage blockers so they
    // re-check and either dequeue a pending WM_QUIT or exit
    // naturally when their own pid no longer owns any windows.
    // Queue disappearance is observable even when it discarded zero entries.
    // ProcessRelease calls here with the compositor held, so this request is
    // consolidated and drained by CompositorUnlock.
    WindowMsgWakeAll();
    return reaped;
}

u32 WindowPostCloseByOwner(u64 pid)
{
    if (pid == 0)
    {
        return 0; // the kernel's own windows
    }
    constexpr u32 kWmClose = 0x0010;
    u32 asked = 0;
    CompositorLock();
    for (WindowHandle h = 0; h < WindowRegistryCount(); ++h)
    {
        if (WindowIsAlive(h) && WindowOwnerPid(h) == pid && WindowGetParent(h) == kWindowInvalid &&
            WindowPostMessage(h, kWmClose, 0, 0))
        {
            ++asked;
        }
    }
    CompositorUnlock();
    return asked;
}

u64 WindowMsgSequenceSnapshot()
{
    return __atomic_load_n(&g_msg_event_sequence, __ATOMIC_ACQUIRE);
}

WindowMsgWaitResult WindowMsgWaitIfSequenceUnchangedCancellable(u64 observed_sequence)
{
    constexpr u64 kSaturated = ~static_cast<u64>(0);
    if (observed_sequence == kSaturated)
    {
        // Once saturated the sequence can no longer prove that no event raced
        // this wait. Refuse to enqueue and let the message pump re-probe.
        return WindowMsgWaitResult::SequenceChanged;
    }

    const sched::WaitQueueBlockResult result =
        sched::WaitQueueBlockIfSequenceUnchangedCancellable(&g_msg_wq, &g_msg_event_sequence, observed_sequence);
    switch (result)
    {
    case sched::WaitQueueBlockResult::Woken:
        return WindowMsgWaitResult::Woken;
    case sched::WaitQueueBlockResult::Cancelled:
        return WindowMsgWaitResult::Cancelled;
    case sched::WaitQueueBlockResult::SequenceChanged:
        return WindowMsgWaitResult::SequenceChanged;
    case sched::WaitQueueBlockResult::TimedOut:
        // The sequence primitive has no timer arm. Fail open to a re-probe if
        // a future scheduler refactor nevertheless surfaces this shared-enum
        // value; sleeping again would be the unsafe choice.
        return WindowMsgWaitResult::SequenceChanged;
    }
    return WindowMsgWaitResult::SequenceChanged;
}

WindowMsgWaitResult WindowMsgWaitIfSequenceUnchangedTimeoutCancellable(u64 observed_sequence, u64 timeout_ticks)
{
    constexpr u64 kSaturated = ~static_cast<u64>(0);
    if (observed_sequence == kSaturated)
        return WindowMsgWaitResult::SequenceChanged;

    const sched::WaitQueueBlockResult result = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
        &g_msg_wq, &g_msg_event_sequence, observed_sequence, timeout_ticks);
    switch (result)
    {
    case sched::WaitQueueBlockResult::Woken:
        return WindowMsgWaitResult::Woken;
    case sched::WaitQueueBlockResult::Cancelled:
        return WindowMsgWaitResult::Cancelled;
    case sched::WaitQueueBlockResult::SequenceChanged:
    case sched::WaitQueueBlockResult::TimedOut:
        return WindowMsgWaitResult::SequenceChanged;
    }
    return WindowMsgWaitResult::SequenceChanged;
}

void WindowMsgWakeAll()
{
    PublishWindowMsgEvent();
    duetos::sched::Task* current = duetos::sched::CurrentTask();
    if (current != nullptr && g_compositor_mutex.owner == current)
    {
        g_msg_wake_pending = true;
        return;
    }

    WakeWindowMsgWaitersNow();
}

namespace
{

void CopyAsciiClamped(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < cap && src[i] != '\0'; ++i)
        {
            const char c = src[i];
            dst[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
    }
    dst[i] = '\0';
}

/// Reserve `bytes` of payload pool, 8-byte aligned. Returns the byte
/// offset, or kWinGdiNoOffset when the pool cannot hold it this cycle.
u32 GdiPoolAlloc(RegisteredWindow& w, u64 bytes)
{
    const u32 start = (w.blit_pool_used + 7u) & ~7u;
    if (start > kWinBlitPoolBytes || bytes > kWinBlitPoolBytes - start)
        return kWinGdiNoOffset;
    w.blit_pool_used = start + static_cast<u32>(bytes);
    return start;
}

void GdiPoolCopy(RegisteredWindow& w, u32 off, const void* src, u64 bytes)
{
    const u8* s = static_cast<const u8*>(src);
    u8* d = w.blit_pool + off;
    for (u64 i = 0; i < bytes; ++i)
        d[i] = s[i];
}

/// Copy a pattern tile into the pool. *out_off is kWinGdiNoOffset for
/// a solid brush. False on a bad tile size or a full pool.
bool GdiPoolBrush(RegisteredWindow& w, const gdiraster::GdiBrush& b, u32* out_off)
{
    *out_off = kWinGdiNoOffset;
    if (b.pat == nullptr)
        return true;
    if (b.pat_w == 0 || b.pat_h == 0 || b.pat_w > kWinGdiMaxPatternSide || b.pat_h > kWinGdiMaxPatternSide)
        return false;
    const u64 bytes = static_cast<u64>(b.pat_w) * b.pat_h * sizeof(u32);
    const u32 off = GdiPoolAlloc(w, bytes);
    if (off == kWinGdiNoOffset)
        return false;
    GdiPoolCopy(w, off, b.pat, bytes);
    *out_off = off;
    return true;
}

// Append a primitive under the window's current clip region, evicting
// the oldest on overflow -- mirrors message-ring overflow policy so
// long-running redrawers don't panic on fullness. The region is
// snapshotted into the payload pool once per paint cycle; a primitive
// whose clip cannot be stored is dropped rather than drawn unclipped.
void GdiTouch(RegisteredWindow& w)
{
    w.gdi_version = ++g_gdi_version_seq;
}

bool PrimListAppend(RegisteredWindow& w, const WinGdiPrim& prim)
{
    GdiTouch(w);
    WinGdiPrim p = prim;
    p.clip_off = 0;
    p.clip_count = 0;
    if (w.clip_enabled)
    {
        if (w.clip_count == 0)
            return true; // empty region: nothing is visible
        if (w.clip_pool_off == kWinGdiNoOffset)
        {
            const u64 bytes = static_cast<u64>(w.clip_count) * sizeof(gdiraster::GdiClipRect);
            const u32 off = GdiPoolAlloc(w, bytes);
            if (off == kWinGdiNoOffset)
                return false;
            GdiPoolCopy(w, off, w.clip, bytes);
            w.clip_pool_off = off;
        }
        p.clip_off = w.clip_pool_off;
        p.clip_count = w.clip_count;
    }
    if (w.prim_count == kWinDisplayListDepth)
    {
        for (u32 i = 1; i < kWinDisplayListDepth; ++i)
        {
            w.prims[i - 1] = w.prims[i];
        }
        w.prim_count = kWinDisplayListDepth - 1;
    }
    w.prims[w.prim_count] = p;
    ++w.prim_count;
    return true;
}

} // namespace

void WindowClientFillRect(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::FillRect;
    p.x = x;
    p.y = y;
    p.w = w;
    p.h = hgt;
    p.colour_rgb = rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientRectangle(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::Rectangle;
    p.x = x;
    p.y = y;
    p.w = w;
    p.h = hgt;
    p.colour_rgb = rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientTextOut(WindowHandle h, i32 x, i32 y, const char* text, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::TextOut;
    p.x = x;
    p.y = y;
    p.colour_rgb = rgb;
    CopyAsciiClamped(p.text, sizeof(p.text), text);
    PrimListAppend(g_windows[h], p);
}

void WindowClientLine(WindowHandle h, i32 x, i32 y, i32 x2, i32 y2, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    // Clip in i64 against a bounded client-local box before computing (w, h)
    // deltas so INT32_MIN/INT32_MAX endpoints can never overflow i32.
    constexpr i64 kLocalLineLimit = 8192;
    i64 cx0 = 0;
    i64 cy0 = 0;
    i64 cx1 = 0;
    i64 cy1 = 0;
    if (!ClipSegmentToRectI64(static_cast<i64>(x), static_cast<i64>(y), static_cast<i64>(x2), static_cast<i64>(y2),
                              -kLocalLineLimit, -kLocalLineLimit, kLocalLineLimit, kLocalLineLimit, &cx0, &cy0, &cx1,
                              &cy1))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::Line;
    p.x = static_cast<i32>(cx0);
    p.y = static_cast<i32>(cy0);
    p.w = static_cast<i32>(cx1 - cx0);
    p.h = static_cast<i32>(cy1 - cy0);
    p.colour_rgb = rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientEllipse(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::Ellipse;
    p.x = x;
    p.y = y;
    p.w = w;
    p.h = hgt;
    p.colour_rgb = rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientFilledEllipse(WindowHandle h, i32 x, i32 y, i32 w, i32 hgt, u32 fill_rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::FilledEllipse;
    p.x = x;
    p.y = y;
    p.w = w;
    p.h = hgt;
    p.colour_rgb = fill_rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientPixel(WindowHandle h, i32 x, i32 y, u32 rgb)
{
    if (!WindowValid(h))
    {
        return;
    }
    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::Pixel;
    p.x = x;
    p.y = y;
    p.w = 1;
    p.h = 1;
    p.colour_rgb = rgb;
    PrimListAppend(g_windows[h], p);
}

void WindowClientBitBlt(WindowHandle h, i32 dst_x, i32 dst_y, const u32* src_pixels, u32 src_w, u32 src_h)
{
    if (!WindowValid(h) || src_pixels == nullptr || src_w == 0 || src_h == 0)
    {
        return;
    }
    RegisteredWindow& w = g_windows[h];
    u64 bytes64 = 0ULL;
    if (!CheckedPixelSurfaceBytes(src_w, src_h, kWinBlitPoolBytes, &bytes64))
    {
        return; // too large or overflow -- caller should have clipped to kWinBlitMaxPx
    }
    const u32 bytes = static_cast<u32>(bytes64);
    const u32 saved_used = w.blit_pool_used;
    const u32 off = GdiPoolAlloc(w, bytes);
    if (off == kWinGdiNoOffset)
    {
        // Pool full for this frame; drop -- the next display-list
        // clear reclaims the space.
        return;
    }
    GdiPoolCopy(w, off, src_pixels, bytes);

    WinGdiPrim p{};
    p.kind = WinGdiPrimKind::Blit;
    p.x = dst_x;
    p.y = dst_y;
    p.w = static_cast<i32>(src_w);
    p.h = static_cast<i32>(src_h);
    p.pool_off = off;
    if (!PrimListAppend(w, p))
        w.blit_pool_used = saved_used;
}

bool WindowClientSetClip(WindowHandle h, const gdiraster::GdiClipRect* rects, u32 count, bool enabled)
{
    if (!WindowValid(h))
        return false;
    RegisteredWindow& w = g_windows[h];
    if (!enabled)
    {
        w.clip_enabled = false;
        w.clip_count = 0;
        w.clip_pool_off = kWinGdiNoOffset;
        return true;
    }
    if (count > kWinClipMaxRects || (count != 0 && rects == nullptr) || !gdiraster::ClipListIsBanded(rects, count))
        return false;
    for (u32 i = 0; i < count; ++i)
        w.clip[i] = rects[i];
    w.clip_count = count;
    w.clip_enabled = true;
    w.clip_pool_off = kWinGdiNoOffset;
    return true;
}

bool WindowClientFillShape(WindowHandle h, const WinGdiFillDesc& d)
{
    if (!WindowValid(h) || d.shape > kWinGdiShapePolygon)
        return false;
    RegisteredWindow& w = g_windows[h];
    if (w.clip_enabled && w.clip_count == 0)
        return true;
    if (d.shape == kWinGdiShapePolygon)
    {
        if (d.pts == nullptr || d.counts == nullptr || d.npts == 0 || d.npts > kWinGdiMaxPoints || d.ncontours == 0 ||
            d.ncontours > kWinGdiMaxContours)
            return false;
        u64 total = 0;
        for (u32 c = 0; c < d.ncontours; ++c)
            total += d.counts[c];
        if (total != d.npts)
            return false;
    }
    const u32 saved_used = w.blit_pool_used;
    GdiShapeRec rec{};
    rec.shape = d.shape;
    rec.winding = d.winding ? 1u : 0u;
    rec.pat_w = d.brush.pat_w;
    rec.pat_h = d.brush.pat_h;
    rec.org_x = d.brush.org_x;
    rec.org_y = d.brush.org_y;
    rec.data_off = kWinGdiNoOffset;
    bool ok = GdiPoolBrush(w, d.brush, &rec.pat_off);
    if (ok && d.shape == kWinGdiShapePolygon)
    {
        rec.ncontours = d.ncontours;
        rec.npts = d.npts;
        const u64 counts_bytes = static_cast<u64>(d.ncontours) * sizeof(u32);
        const u64 pts_bytes = static_cast<u64>(d.npts) * sizeof(gdiraster::GdiPoint);
        rec.data_off = GdiPoolAlloc(w, counts_bytes + pts_bytes);
        ok = rec.data_off != kWinGdiNoOffset;
        if (ok)
        {
            GdiPoolCopy(w, rec.data_off, d.counts, counts_bytes);
            auto* dst = reinterpret_cast<gdiraster::GdiPoint*>(w.blit_pool + rec.data_off + counts_bytes);
            for (u32 i = 0; i < d.npts; ++i)
            {
                dst[i].x = gdiraster::ClampCoord(d.pts[i].x);
                dst[i].y = gdiraster::ClampCoord(d.pts[i].y);
            }
        }
    }
    WinGdiPrim p{};
    if (ok)
    {
        p.ext_off = GdiPoolAlloc(w, sizeof(rec));
        ok = p.ext_off != kWinGdiNoOffset;
    }
    if (ok)
    {
        GdiPoolCopy(w, p.ext_off, &rec, sizeof(rec));
        p.kind = WinGdiPrimKind::Shape;
        p.rop2 = d.rop2;
        p.x = d.x;
        p.y = d.y;
        p.w = d.w;
        p.h = d.h;
        p.colour_rgb = d.brush.rgb;
        ok = PrimListAppend(w, p);
    }
    if (!ok)
        w.blit_pool_used = saved_used;
    return ok;
}

bool WindowClientStroke(WindowHandle h, const WinGdiStrokeDesc& d)
{
    if (!WindowValid(h) || d.shape > kWinGdiStrokeEllipse || !gdiraster::DashValid(d.pen) || d.pen.width > 1024 ||
        d.pen.cap > gdiraster::kCapFlat || d.pen.join > gdiraster::kJoinMiter)
        return false;
    RegisteredWindow& w = g_windows[h];
    if (w.clip_enabled && w.clip_count == 0)
        return true;
    const bool poly = d.shape != kWinGdiStrokeEllipse;
    if (poly && (d.pts == nullptr || d.npts == 0 || d.npts > kWinGdiMaxPoints))
        return false;
    const u32 saved_used = w.blit_pool_used;
    GdiStrokeRec rec{};
    rec.pen = d.pen;
    rec.shape = d.shape;
    rec.inside = d.inside ? 1u : 0u;
    rec.data_off = kWinGdiNoOffset;
    bool ok = true;
    if (poly)
    {
        rec.npts = d.npts;
        rec.data_off = GdiPoolAlloc(w, static_cast<u64>(d.npts) * sizeof(gdiraster::GdiPoint));
        ok = rec.data_off != kWinGdiNoOffset;
        if (ok)
        {
            auto* dst = reinterpret_cast<gdiraster::GdiPoint*>(w.blit_pool + rec.data_off);
            for (u32 i = 0; i < d.npts; ++i)
            {
                dst[i].x = gdiraster::ClampCoord(d.pts[i].x);
                dst[i].y = gdiraster::ClampCoord(d.pts[i].y);
            }
        }
    }
    WinGdiPrim p{};
    if (ok)
    {
        p.ext_off = GdiPoolAlloc(w, sizeof(rec));
        ok = p.ext_off != kWinGdiNoOffset;
    }
    if (ok)
    {
        GdiPoolCopy(w, p.ext_off, &rec, sizeof(rec));
        p.kind = WinGdiPrimKind::Stroke;
        p.rop2 = d.rop2;
        p.x = d.x;
        p.y = d.y;
        p.w = d.w;
        p.h = d.h;
        p.colour_rgb = d.pen.rgb;
        ok = PrimListAppend(w, p);
    }
    if (!ok)
        w.blit_pool_used = saved_used;
    return ok;
}

bool WindowClientBitBltRop(WindowHandle h, i32 dst_x, i32 dst_y, const u32* src_pixels, u32 src_w, u32 src_h, u32 rop3,
                           const gdiraster::GdiBrush& brush)
{
    if (!WindowValid(h) || src_w == 0 || src_h == 0 || src_w > 0x7FFFFFFFu || src_h > 0x7FFFFFFFu)
        return false;
    if (gdiraster::Rop3UsesSrc(rop3) && src_pixels == nullptr)
        return false;
    RegisteredWindow& w = g_windows[h];
    if (w.clip_enabled && w.clip_count == 0)
        return true;
    const u32 saved_used = w.blit_pool_used;
    WinGdiPrim p{};
    p.pool_off = kWinGdiNoOffset;
    bool ok = true;
    if (gdiraster::Rop3UsesSrc(rop3))
    {
        u64 bytes = 0ULL;
        if (!CheckedPixelSurfaceBytes(src_w, src_h, kWinBlitPoolBytes, &bytes))
            return false;
        p.pool_off = GdiPoolAlloc(w, bytes);
        ok = p.pool_off != kWinGdiNoOffset;
        if (ok)
            GdiPoolCopy(w, p.pool_off, src_pixels, bytes);
    }
    GdiBlitRec rec{};
    rec.rop3 = rop3;
    rec.rgb = brush.rgb;
    rec.pat_w = brush.pat_w;
    rec.pat_h = brush.pat_h;
    rec.org_x = brush.org_x;
    rec.org_y = brush.org_y;
    ok = ok && GdiPoolBrush(w, brush, &rec.pat_off);
    if (ok)
    {
        p.ext_off = GdiPoolAlloc(w, sizeof(rec));
        ok = p.ext_off != kWinGdiNoOffset;
    }
    if (ok)
    {
        GdiPoolCopy(w, p.ext_off, &rec, sizeof(rec));
        p.kind = WinGdiPrimKind::BlitRop;
        p.x = dst_x;
        p.y = dst_y;
        p.w = static_cast<i32>(src_w);
        p.h = static_cast<i32>(src_h);
        ok = PrimListAppend(w, p);
    }
    if (!ok)
        w.blit_pool_used = saved_used;
    return ok;
}

bool WindowClientTextEx(WindowHandle h, const WinGdiTextDesc& d)
{
    if (!WindowValid(h) || d.text == nullptr || d.len == 0 || d.len > kWinTextLongMax || d.glyph == nullptr ||
        (d.glyph_h != 8 && d.glyph_h != 16) || d.cell_w == 0 || d.cell_w > 256 || d.cell_h == 0 || d.cell_h > 256)
        return false;
    RegisteredWindow& w = g_windows[h];
    if (w.clip_enabled && w.clip_count == 0)
        return true;
    const u32 saved_used = w.blit_pool_used;
    GdiTextRec rec{};
    rec.glyph = d.glyph;
    rec.len = d.len;
    rec.glyph_h = d.glyph_h;
    rec.cell_w = d.cell_w;
    rec.cell_h = d.cell_h;
    rec.escapement = d.escapement;
    rec.bg = d.bg;
    rec.flags = (d.opaque ? 1u : 0u) | (d.underline ? 2u : 0u) | (d.strikeout ? 4u : 0u);
    rec.data_off = GdiPoolAlloc(w, d.len);
    bool ok = rec.data_off != kWinGdiNoOffset;
    WinGdiPrim p{};
    if (ok)
    {
        char* dst = reinterpret_cast<char*>(w.blit_pool + rec.data_off);
        for (u32 i = 0; i < d.len; ++i)
        {
            const char c = d.text[i];
            dst[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
        p.ext_off = GdiPoolAlloc(w, sizeof(rec));
        ok = p.ext_off != kWinGdiNoOffset;
    }
    if (ok)
    {
        GdiPoolCopy(w, p.ext_off, &rec, sizeof(rec));
        p.kind = WinGdiPrimKind::TextEx;
        p.rop2 = d.rop2;
        p.x = d.x;
        p.y = d.y;
        p.colour_rgb = d.fg;
        ok = PrimListAppend(w, p);
    }
    if (!ok)
        w.blit_pool_used = saved_used;
    return ok;
}

bool WindowClientReadPixel(WindowHandle h, i32 x, i32 y, u32* out_rgb)
{
    if (!WindowValid(h) || out_rgb == nullptr)
        return false;
    const RegisteredWindow& w = g_windows[h];
    const WindowChrome& c = w.chrome;
    const TitlebarRect cr = ComputeWindowClientRect(c.x, c.y, c.w, c.h, EffectiveTitleHeight(c));
    if (x < 0 || y < 0 || static_cast<u32>(x) >= cr.w || static_cast<u32>(y) >= cr.h)
        return false;
    const u32 base_rgb = c.colour_client & 0x00FFFFFFu;
    const u64 key[GdiReadTile::kKeyWords] = {static_cast<u64>(h) | (static_cast<u64>(w.generation) << 32),
                                             w.gdi_version, static_cast<u64>(cr.w) | (static_cast<u64>(cr.h) << 32),
                                             base_rgb};
    auto fill = [&](u32* px, u32 tx, u32 ty, u32 tw, u32 th)
    {
        // Seed with what the compositor paints under the display list:
        // the presented surface where it reaches, else the client fill.
        for (u32 j = 0; j < th; ++j)
        {
            const u32 cy = ty + j;
            for (u32 i = 0; i < tw; ++i)
            {
                const u32 cx = tx + i;
                u32 rgb = base_rgb;
                if (w.present_pixels != nullptr && cx < w.present_w && cy < w.present_h)
                    rgb = w.present_pixels[static_cast<u64>(cy) * w.present_w + cx] & 0x00FFFFFFu;
                px[static_cast<u64>(j) * tw + i] = rgb;
            }
        }
        // Full client bounds, tile-sized sink: every primitive lands as
        // the compositor draws it. Tile origin and extent are within the
        // client rect plus one tile (< 2^31), so the i32 casts are exact.
        gdiraster::TileSink sink{px, static_cast<i32>(tx), static_cast<i32>(ty), static_cast<i32>(tw),
                                 static_cast<i32>(th)};
        u64 work = kGdiWindowWorkBudget;
        for (u32 p = 0; p < w.prim_count; ++p)
            ReplayGdiPrim(sink, w, w.prims[p], cr.w, cr.h, &work);
    };
    *out_rgb = g_gdi_read_tile.Read(key, static_cast<u32>(x), static_cast<u32>(y), cr.w, fill) & 0x00FFFFFFu;
    return true;
}

void WindowClearDisplayList(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].prim_count = 0;
    g_windows[h].blit_pool_used = 0;
    g_windows[h].clip_pool_off = kWinGdiNoOffset;
    GdiTouch(g_windows[h]);
}

namespace
{
constinit bool s_displaylist_selftest_passed = false;
constinit bool s_window_message_identity_selftest_passed = false;
} // namespace

// Guards the per-window GDI display-list invariants the BeginPaint
// paint cycle depends on: a fresh window starts empty, the ring caps
// at kWinDisplayListDepth and evicts oldest on overflow, and
// WindowClearDisplayList (the reset SYS_WIN_BEGIN_PAINT issues each
// frame) returns the list — and the blit-pool bump — to empty. A
// regression here is what makes a Win32 PE's client area ghost or
// silently lose its earliest primitives, so it earns a boot gate.
void WindowDisplayListSelfTest()
{
    using duetos::arch::SerialWrite;

    // Register a scratch window and close it afterward. Closed slots are
    // generation-bumped on reuse, so the self-test leaves no live slot behind.
    const WindowHandle saved_active = g_active_window;

    WindowChrome chrome{};
    chrome.w = 200;
    chrome.h = 120;
    chrome.title_height = 22;
    const WindowHandle h = WindowRegister(chrome, "dl-selftest");
    if (h != kWindowInvalid)
    {
        g_windows[h].ring3_generation = true;
    }

    u32 fail_code = 0;
    const char* fail_msg = nullptr;

    if (h == kWindowInvalid)
    {
        fail_code = 0xD0;
        fail_msg = "[displaylist-selftest] FAIL register returned invalid handle";
    }
    else if (g_windows[h].prim_count != 0)
    {
        fail_code = 0xD1;
        fail_msg = "[displaylist-selftest] FAIL fresh window prim_count != 0";
    }
    else
    {
        // Fill the ring to exactly the cap; encode the append index
        // in the colour so eviction order is observable.
        for (u32 i = 0; i < kWinDisplayListDepth; ++i)
        {
            WindowClientFillRect(h, 0, 0, 1, 1, i);
        }
        if (g_windows[h].prim_count != kWinDisplayListDepth)
        {
            fail_code = 0xD2;
            fail_msg = "[displaylist-selftest] FAIL ring did not reach cap";
        }
        else
        {
            // One more append must hold the cap and evict the oldest
            // (colour 0), leaving the second-appended prim (colour 1)
            // at slot 0.
            WindowClientFillRect(h, 0, 0, 1, 1, 0xABCDEF);
            if (g_windows[h].prim_count != kWinDisplayListDepth)
            {
                fail_code = 0xD3;
                fail_msg = "[displaylist-selftest] FAIL cap exceeded after overflow";
            }
            else if (g_windows[h].prims[0].colour_rgb != 1)
            {
                fail_code = 0xD4;
                fail_msg = "[displaylist-selftest] FAIL overflow did not evict oldest";
            }
            else
            {
                // The reset BeginPaint relies on every paint cycle.
                WindowClearDisplayList(h);
                if (g_windows[h].prim_count != 0 || g_windows[h].blit_pool_used != 0)
                {
                    fail_code = 0xD5;
                    fail_msg = "[displaylist-selftest] FAIL clear left residual state";
                }
            }
        }
    }
    if (h != kWindowInvalid)
    {
        WindowClose(h);
    }

    g_active_window = saved_active;

    if (fail_msg != nullptr)
    {
        SerialWrite(fail_msg);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, fail_code);
        return;
    }

    SerialWrite("[displaylist-selftest] PASS\n");
    s_displaylist_selftest_passed = true;
}

bool WindowDisplayListSelfTestPassed()
{
    return s_displaylist_selftest_passed;
}

void WindowMessageIdentitySelfTest()
{
    using duetos::arch::SerialWrite;

    s_window_message_identity_selftest_passed = false;
    GuiMessageQueueSelfTest();

    WindowChrome chrome{};
    chrome.w = 64;
    chrome.h = 64;
    chrome.title_height = 18;

    const WindowHandle saved_active = g_active_window;
    const u32 saved_widget_count = g_widget_count;
    const WindowHandle first = WindowRegister(chrome, "hwnd-selftest-a");
    bool scratch_widget_registered = false;
    if (first != kWindowInvalid)
    {
        g_windows[first].ring3_generation = true;
        constexpr u64 kOwnerPid = 0x47554950u;
        constexpr u64 kOwnerTid = 0x47554954u;
        g_windows[first].owner_pid = kOwnerPid;
        g_windows[first].owner_tid = kOwnerTid;

        ButtonWidget scratch{};
        scratch.id = 0xABABA001u;
        scratch.x = 1;
        scratch.y = 1;
        scratch.w = 8;
        scratch.h = 8;
        scratch.owner = first;
        scratch_widget_registered = WidgetRegisterButton(scratch);
    }
    const u32 first_public = WindowPublicHandle(first);
    u32 fail_code = 0;
    const char* fail_message = nullptr;

    if (!GuiMessageQueueSelfTestPassed())
    {
        fail_code = 0x720;
        fail_message = "[hwnd-selftest] FAIL task queue dependency";
    }
    else if (first == kWindowInvalid || first_public == 0 || (first_public & 0xFF000000u) != 0 ||
             WindowResolvePublicHandle(first_public) != first)
    {
        fail_code = 0x721;
        fail_message = "[hwnd-selftest] FAIL first encoding";
    }
    else if (!WindowOwnedByProcess(first, 0x47554950u) || WindowOwnedByProcess(first, 0x47554951u) ||
             WindowOwnedByProcess(first, 0))
    {
        fail_code = 0x725;
        fail_message = "[hwnd-selftest] FAIL post ownership policy";
    }
    else if (!scratch_widget_registered)
    {
        fail_code = 0x726;
        fail_message = "[hwnd-selftest] FAIL widget fixture registration";
    }

    const MenuItem scratch_menu{"identity", 1, 0, nullptr, 0};
    MenuOpenWindow(&scratch_menu, 1, 0, 0, 0xC0FFEEu, first_public);
    const bool window_menu_identity_ok = MenuContext() == 0xC0FFEEu && MenuWindowIdentity() == first_public;
    MenuClose();
    MenuOpen(&scratch_menu, 1, 0, 0, 0x1234u);
    const bool generic_menu_identity_ok = MenuContext() == 0x1234u && MenuWindowIdentity() == 0;
    MenuClose();
    if (fail_message == nullptr && !window_menu_identity_ok)
    {
        fail_code = 0x728;
        fail_message = "[hwnd-selftest] FAIL window menu identity separation";
    }
    else if (fail_message == nullptr && !generic_menu_identity_ok)
    {
        fail_code = 0x729;
        fail_message = "[hwnd-selftest] FAIL generic menu identity reset";
    }

    if (first != kWindowInvalid)
    {
        WindowClose(first);
    }
    if (fail_message == nullptr && WindowResolvePublicHandle(first_public) != kWindowInvalid)
    {
        fail_code = 0x722;
        fail_message = "[hwnd-selftest] FAIL stale handle survived close";
    }

    const WindowHandle second = WindowRegister(chrome, "hwnd-selftest-b");
    if (second != kWindowInvalid)
    {
        g_windows[second].ring3_generation = true;
    }
    const u32 second_public = WindowPublicHandle(second);
    if (fail_message == nullptr &&
        (second == kWindowInvalid || second != first || second_public == 0 || second_public == first_public ||
         WindowResolvePublicHandle(second_public) != second ||
         WindowResolvePublicHandle(first_public) != kWindowInvalid))
    {
        fail_code = 0x723;
        fail_message = "[hwnd-selftest] FAIL generation reuse";
    }
    if (fail_message == nullptr)
    {
        bool stale_widget_owner = g_widget_count != saved_widget_count;
        for (u32 i = 0; i < g_widget_count && !stale_widget_owner; ++i)
        {
            stale_widget_owner = g_widgets[i].owner == second;
        }
        if (stale_widget_owner)
        {
            fail_code = 0x727;
            fail_message = "[hwnd-selftest] FAIL widget owner survived slot reuse";
        }
    }

    if (second != kWindowInvalid)
    {
        // Close the live generation normally so create/destroy diagnostics
        // retain a matching public identity. Then force the dead scratch slot
        // to the allocation boundary and prove WindowRegister retires it
        // instead of wrapping it back to generation one.
        const u32 saved_generation = g_windows[second].generation;
        WindowClose(second);
        g_windows[second].generation = kWindowHandleGenerationMask;
        g_windows[second].retired = false;
        const WindowHandle replacement = WindowRegister(chrome, "hwnd-selftest-saturation");
        if (replacement != kWindowInvalid)
        {
            g_windows[replacement].ring3_generation = true;
        }
        if (fail_message == nullptr &&
            (!g_windows[second].retired || replacement == kWindowInvalid || replacement == second))
        {
            fail_code = 0x724;
            fail_message = "[hwnd-selftest] FAIL saturated slot retirement";
        }
        if (replacement != kWindowInvalid)
        {
            WindowClose(replacement);
        }
        g_windows[second].generation = saved_generation;
        g_windows[second].retired = false;
    }
    (void)PurgeWidgetsForOwner(first);
    g_active_window = saved_active;

    if (fail_message != nullptr)
    {
        SerialWrite(fail_message);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, fail_code);
        return;
    }

    s_window_message_identity_selftest_passed = true;
    SerialWrite("[hwnd-selftest] PASS\n");
}

bool WindowMessageIdentitySelfTestPassed()
{
    return s_window_message_identity_selftest_passed;
}

namespace
{
bool s_foreground_lock_selftest_passed = false;
}

void WindowForegroundLockSelfTest()
{
    using duetos::arch::SerialWrite;

    s_foreground_lock_selftest_passed = false;
    WindowChrome chrome{};
    chrome.w = 64;
    chrome.h = 64;
    chrome.title_height = 18;

    const WindowHandle saved_active = g_active_window;
    // ring3_generation keeps closed scratch slots reusable (native-raw slots retire).
    const WindowHandle legit = WindowRegister(chrome, "fg-selftest-legit");
    const WindowHandle user = WindowRegister(chrome, "fg-selftest-user");
    const WindowHandle refused = WindowRegister(chrome, "fg-selftest-refused");
    const bool fixtures = legit != kWindowInvalid && user != kWindowInvalid && refused != kWindowInvalid;
    const char* fail_message = nullptr;
    u32 fail_code = 0;

    if (!fixtures)
    {
        fail_code = 0x740;
        fail_message = "[fg-selftest] FAIL fixture registration";
    }
    else
    {
        g_windows[legit].ring3_generation = true;
        g_windows[user].ring3_generation = true;
        g_windows[refused].ring3_generation = true;
        // The refused creator never owned the foreground: undo WindowRegister's
        // activation and bury the window, exactly as DoWinCreate does.
        WindowRestoreActive(user);
        WindowDemoteBelowActive(refused);
        if (WindowActive() != user)
        {
            fail_code = 0x741;
            fail_message = "[fg-selftest] FAIL refused create changed the active window";
        }
        else if (g_z_order_count == 0 || g_z_order[0] != refused)
        {
            fail_code = 0x742;
            fail_message = "[fg-selftest] FAIL refused window not at bottom of z-order";
        }
        else
        {
            // User closes the window they type in: the legit window, not the
            // refused one, must inherit the keyboard.
            WindowClose(user);
            if (WindowActive() == refused)
            {
                fail_code = 0x743;
                fail_message = "[fg-selftest] FAIL refused window became active after Alt+F4";
            }
            else
            {
                // Hide the active window: still must not fall back to refused.
                WindowSetVisible(legit, false);
                if (WindowActive() == refused)
                {
                    fail_code = 0x744;
                    fail_message = "[fg-selftest] FAIL refused window became active after hide";
                }
                else
                {
                    // An explicit raise (user Alt+Tab / click) lifts the restriction.
                    WindowRaise(refused);
                    if (WindowActive() != refused || g_windows[refused].no_focus_fallback)
                    {
                        fail_code = 0x745;
                        fail_message = "[fg-selftest] FAIL explicit raise did not clear the fallback exclusion";
                    }
                }
            }
        }
    }
    if (fixtures)
    {
        if (WindowValid(user))
            WindowClose(user);
        WindowClose(legit);
        WindowClose(refused);
    }
    g_active_window = saved_active;

    if (fail_message != nullptr)
    {
        SerialWrite(fail_message);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, fail_code);
        return;
    }
    s_foreground_lock_selftest_passed = true;
    SerialWrite("[fg-selftest] PASS\n");
}

bool WindowForegroundLockSelfTestPassed()
{
    return s_foreground_lock_selftest_passed;
}

bool WindowIsVisible(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].visible;
}

void WindowSetVisible(WindowHandle h, bool visible)
{
    if (!WindowValid(h))
    {
        return;
    }
    const bool was_visible = g_windows[h].visible;
    g_windows[h].visible = visible;
    if (!visible && !g_tooltip_is_taskbar && g_tooltip_widget != kWidgetInvalid && g_tooltip_widget < g_widget_count &&
        g_widgets[g_tooltip_widget].owner == h)
    {
        g_tooltip_widget = kWidgetInvalid;
    }
    if (!visible && g_snap_popover.open && g_snap_popover.window == h)
    {
        g_snap_popover = {};
    }
    if (!visible && WindowTabsIsGrouped(static_cast<u32>(h)))
    {
        WindowTabsRemoveWindow(static_cast<u32>(h));
    }
    // If we just hid the active window, promote the next
    // visible + alive window (preferring any newly promoted
    // tab peer in the same group) so focus doesn't dangle.
    if (!visible && g_active_window == h)
    {
        g_active_window = kWindowInvalid;
        for (u32 i = g_z_order_count; i > 0; --i)
        {
            const WindowHandle candidate = g_z_order[i - 1];
            if (candidate != h && WindowValid(candidate) && g_windows[candidate].visible &&
                !g_windows[candidate].no_focus_fallback && BspWindowVisibleOnCurrentWorkspace(candidate))
            {
                g_active_window = candidate;
                break;
            }
        }
    }
    if (was_visible != visible && g_bsp_mgr.IsAutoBspEnabled())
    {
        DesktopApplyBspTiling();
    }
}

u32 WindowEffectiveTitleHeight(WindowHandle h)
{
    return WindowValid(h) ? EffectiveTitleHeight(g_windows[h].chrome) : 0u;
}

bool WindowSetTitle(WindowHandle h, const char* ascii_src)
{
    if (!WindowValid(h))
    {
        return false;
    }
    StoreTitle(g_windows[h], ascii_src);
    (void)WindowTabsUpdateTitle(static_cast<u32>(h), ascii_src);
    const u8 abi = ClassifyWindowAbiLocked(h);
    (void)WindowTabsUpdateAbi(static_cast<u32>(h), abi);
    TaskbarSetWindowAbi(static_cast<u32>(h), abi);
    // Keep the screen reader's window name in step with the visible title
    // (the sanitised stored copy, same text the title bar paints).
    duetos::i18n::UiNotifyWindowTitleChanged(WindowPublicHandle(h), g_windows[h].title);
    return true;
}

bool WindowSetSubtitle(WindowHandle h, const char* ascii_src)
{
    if (!WindowValid(h))
    {
        return false;
    }
    StoreSubtitle(g_windows[h], ascii_src);
    return true;
}

const char* WindowGetSubtitle(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return nullptr;
    }
    return g_windows[h].mut_subtitle;
}

// --- Async keyboard state -----------------------------------------

void WindowInputTrackKey(u16 code, bool down)
{
    const u32 idx = code & 0xFF;
    const u32 byte = idx / 8;
    const u8 mask = static_cast<u8>(1u << (idx % 8));
    if (!down)
    {
        g_vk_state[byte] &= static_cast<u8>(~mask);
        g_vk_overlay[byte] &= static_cast<u8>(~mask);
        return;
    }
    // The first press says whose the key is; the repeats that follow do not.
    if ((g_vk_state[byte] & mask) == 0 && OverlayKeyboardOwner() != OverlaySurface::Desktop)
    {
        g_vk_overlay[byte] |= mask;
    }
    g_vk_state[byte] |= mask;
}

void WindowInputReleaseAllKeys()
{
    for (u8& keys : g_vk_state)
        keys = 0;
    for (u8& keys : g_vk_overlay)
        keys = 0;
}

bool WindowKeyIsDown(u16 code)
{
    const u32 idx = code & 0xFF;
    const u32 byte = idx / 8;
    const u32 bit = idx % 8;
    return (g_vk_state[byte] & (1u << bit)) != 0;
}

bool WindowKeyIsOverlays(u16 code)
{
    const u32 idx = code & 0xFF;
    return (g_vk_overlay[idx / 8] & (1u << (idx % 8))) != 0;
}

void WindowSetModifierState(u8 modifiers)
{
    g_modifier_state = modifiers;
}

u8 WindowModifierState()
{
    return g_modifier_state;
}

void WindowSetDoubleClickTicks(u32 ticks)
{
    // Floor + cap so a misconfigured Settings input can't make
    // DC undetectable (0 ticks) or wedge the user (a 30-second
    // threshold). 5..200 ticks ≈ 50 ms..2 s.
    if (ticks < 5)
        ticks = 5;
    if (ticks > 200)
        ticks = 200;
    g_dbl_click_ticks = ticks;
}

u32 WindowDoubleClickTicks()
{
    return g_dbl_click_ticks;
}

void WindowSetMouseSensitivity(u8 scale)
{
    g_mouse_sensitivity = scale;
}

u8 WindowMouseSensitivity()
{
    return g_mouse_sensitivity;
}

void WindowSetMouseButtonSwap(bool swap)
{
    g_mouse_button_swap = swap;
}

bool WindowMouseButtonSwap()
{
    return g_mouse_button_swap;
}

// --- Cursor accessors ---------------------------------------------

void WindowGetCursor(u32* x_out, u32* y_out)
{
    u32 cx = 0, cy = 0;
    CursorPosition(&cx, &cy);
    if (x_out)
        *x_out = cx;
    if (y_out)
        *y_out = cy;
}

void WindowSetCursor(u32 x, u32 y)
{
    u32 cx = 0, cy = 0;
    CursorPosition(&cx, &cy);
    const auto fb = FramebufferGet();
    const i8 dx = ClampCursorDeltaI64(x, cx, fb.width);
    const i8 dy = ClampCursorDeltaI64(y, cy, fb.height);
    CursorHide();
    CursorMove(dx, dy);
    CursorShow();
}

// --- Mouse capture ------------------------------------------------

WindowHandle WindowSetCapture(WindowHandle h)
{
    WindowHandle prev = g_mouse_capture;
    if (prev != kWindowInvalid && !WindowValid(prev))
    {
        g_mouse_capture = kWindowInvalid;
        prev = kWindowInvalid;
    }

    if (h == kWindowInvalid || !WindowValid(h))
    {
        // Refuse to let an invalid/foreign handle clear a live ring-3
        // capture or disclose the current capture owner.
        if (prev != kWindowInvalid && g_windows[prev].owner_pid != 0)
        {
            return kWindowInvalid;
        }
        g_mouse_capture = kWindowInvalid;
        return kWindowInvalid;
    }

    const u64 caller_pid = g_windows[h].owner_pid;
    if (caller_pid != 0)
    {
        if (!g_windows[h].visible)
        {
            // Hidden background windows cannot seize global mouse capture.
            return kWindowInvalid;
        }
        // Only the foreground process may acquire or steal global mouse
        // capture (permits its active window and its own visible child/popup
        // windows while preventing background ring-3 capture hijacking).
        const bool is_foreground_proc = (g_active_window != kWindowInvalid && WindowValid(g_active_window) &&
                                         g_windows[g_active_window].owner_pid == caller_pid);
        if (!is_foreground_proc)
        {
            return kWindowInvalid;
        }
    }

    if (prev != kWindowInvalid && g_windows[prev].owner_pid != caller_pid)
    {
        // Never leak a foreign/kernel previous capture HWND across processes.
        g_mouse_capture = h;
        return kWindowInvalid;
    }

    g_mouse_capture = h;
    return prev;
}

void WindowReleaseCapture()
{
    g_mouse_capture = kWindowInvalid;
}

WindowHandle WindowGetCapture()
{
    if (g_mouse_capture != kWindowInvalid && !WindowValid(g_mouse_capture))
    {
        // Capture owner died without releasing. Reset so we
        // don't keep routing to a dead slot.
        g_mouse_capture = kWindowInvalid;
    }
    return g_mouse_capture;
}

// --- Clipboard ----------------------------------------------------

namespace
{

bool ClipboardEqual(const char* a, u32 a_len, const char* b, u32 b_len)
{
    if (a_len != b_len)
        return false;
    for (u32 i = 0; i < a_len; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

// Push the current active clipboard onto the front of the history
// ring. Dedupes against slot 0 — setting the same payload twice
// leaves the ring unchanged. Caller must hold the compositor /
// clipboard discipline (which today amounts to "called from the
// keyboard reader thread"). `remote` is the payload's origin; a deduped
// entry keeps the lower trust of the two.
void ClipboardHistoryPushFront(const char* text, u32 len, bool remote)
{
    if (len == 0)
        return;
    if (g_clipboard_hist[0].used && ClipboardEqual(g_clipboard_hist[0].text, g_clipboard_hist[0].len, text, len))
    {
        g_clipboard_hist[0].remote = g_clipboard_hist[0].remote || remote;
        return;
    }
    // Shift slots [0..N-2] down to [1..N-1]; oldest falls off.
    for (u32 i = kWindowClipboardHistoryDepth - 1; i > 0; --i)
    {
        g_clipboard_hist[i] = g_clipboard_hist[i - 1];
    }
    auto& s = g_clipboard_hist[0];
    s.used = true;
    s.len = len;
    s.remote = remote;
    for (u32 i = 0; i < len; ++i)
        s.text[i] = text[i];
    s.text[len] = '\0';
}

// Replace the active clipboard; `remote` is the writer's origin (see
// g_clipboard_remote). Caller holds the compositor lock.
void ClipboardStore(const char* text, bool remote)
{
    // Capture the previous content first so we can promote it to
    // history before overwriting. An empty previous slot is not
    // pushed (nothing to remember).
    char prev[kWindowClipboardMax] = {};
    u32 prev_len = g_clipboard_len;
    if (prev_len >= kWindowClipboardMax)
        prev_len = kWindowClipboardMax - 1;
    for (u32 i = 0; i < prev_len; ++i)
        prev[i] = g_clipboard[i];
    const bool prev_remote = g_clipboard_remote;

    u32 i = 0;
    if (text != nullptr)
    {
        for (; i + 1 < kWindowClipboardMax && text[i] != '\0'; ++i)
        {
            const char c = text[i];
            g_clipboard[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
    }
    g_clipboard[i] = '\0';
    g_clipboard_len = i;

    // Don't push if the new content is identical to the old —
    // that's just a no-op set, not a clipboard transition.
    if (!ClipboardEqual(prev, prev_len, g_clipboard, g_clipboard_len))
    {
        ClipboardHistoryPushFront(prev, prev_len, prev_remote);
    }
    ClipboardScrub(prev, prev_len); // may be a password; do not leave it on the stack
    g_clipboard_remote = remote;
    g_clipboard_utf8.Wipe();
}

} // namespace

void WindowClipboardSetText(const char* text)
{
    // The writer is whoever's desktop input is being dispatched: a kernel
    // app's copy runs inside the reader that delivered the key or click.
    ClipboardStore(text, input::CurrentDesktopInputSource() != input::InputSource::Local);
}

void WindowClipboardSetTextUntrusted(const char* text)
{
    ClipboardStore(text, true);
}

bool WindowClipboardIsRemoteOrigin()
{
    return g_clipboard_remote;
}

void WindowClipboardClear()
{
    // Volatile byte stores: the active buffer and every history slot are
    // wiped, not just their lengths, and the compiler may not drop the
    // scrub as a dead store. SetText("") is not enough: it would push the
    // old payload onto the history ring.
    volatile char* clip = g_clipboard;
    for (u32 i = 0; i < kWindowClipboardMax; ++i)
        clip[i] = '\0';
    g_clipboard_len = 0;
    g_clipboard_remote = false;
    g_clipboard_utf8.Wipe();
    for (u32 s = 0; s < kWindowClipboardHistoryDepth; ++s)
    {
        volatile char* text = g_clipboard_hist[s].text;
        for (u32 i = 0; i < kWindowClipboardMax; ++i)
            text[i] = '\0';
        g_clipboard_hist[s].used = false;
        g_clipboard_hist[s].len = 0;
        g_clipboard_hist[s].remote = false;
    }
}

u32 WindowClipboardGetText(char* dst, u32 cap)
{
    if (dst == nullptr || cap == 0)
    {
        return 0;
    }
    u32 n = g_clipboard_len;
    if (n > cap - 1)
        n = cap - 1;
    for (u32 i = 0; i < n; ++i)
    {
        dst[i] = g_clipboard[i];
    }
    dst[n] = '\0';
    return n;
}

u32 WindowClipboardLength()
{
    return g_clipboard_len;
}

u32 WindowClipboardHistoryCount()
{
    u32 n = 0;
    for (u32 i = 0; i < kWindowClipboardHistoryDepth; ++i)
    {
        if (g_clipboard_hist[i].used)
            ++n;
    }
    return n;
}

u32 WindowClipboardHistoryGet(u32 idx, char* dst, u32 cap)
{
    if (dst == nullptr || cap == 0)
        return 0;
    if (idx >= kWindowClipboardHistoryDepth)
        return 0;
    const auto& s = g_clipboard_hist[idx];
    if (!s.used)
        return 0;
    u32 n = s.len;
    if (n > cap - 1)
        n = cap - 1;
    for (u32 i = 0; i < n; ++i)
        dst[i] = s.text[i];
    dst[n] = '\0';
    return n;
}

bool WindowClipboardHistoryRotate()
{
    // Rotate: active <- ring[0]; ring shifts left so older entries
    // become reachable. The displaced active is pushed onto the
    // ring front (so re-rotating cycles the most recent two).
    if (!g_clipboard_hist[0].used)
        return false;

    char old_active[kWindowClipboardMax];
    const u32 old_active_len = g_clipboard_len;
    for (u32 i = 0; i < old_active_len; ++i)
        old_active[i] = g_clipboard[i];
    old_active[old_active_len] = '\0';
    const bool old_active_remote = g_clipboard_remote;

    // Promote ring[0] to active. The promoted text keeps its origin, and a
    // rotate from a non-Local line marks it too: which payload is active is
    // then that line's choice, whoever wrote the text.
    const bool remote_pick = input::CurrentDesktopInputSource() != input::InputSource::Local;
    g_clipboard_remote = g_clipboard_hist[0].remote || remote_pick;
    const u32 nl = g_clipboard_hist[0].len;
    for (u32 i = 0; i < nl; ++i)
        g_clipboard[i] = g_clipboard_hist[0].text[i];
    g_clipboard[nl] = '\0';
    g_clipboard_len = nl;
    g_clipboard_utf8.Wipe();

    // Shift the rest of the ring down, freeing the tail slot.
    for (u32 i = 0; i + 1 < kWindowClipboardHistoryDepth; ++i)
    {
        g_clipboard_hist[i] = g_clipboard_hist[i + 1];
    }
    auto& tail = g_clipboard_hist[kWindowClipboardHistoryDepth - 1];
    tail.used = false;
    tail.len = 0;
    tail.remote = false;
    tail.text[0] = '\0';

    // The displaced active goes to the new ring front so the user
    // can rotate back to it.
    if (old_active_len > 0)
    {
        ClipboardHistoryPushFront(old_active, old_active_len, old_active_remote);
    }
    ClipboardScrub(old_active, old_active_len);
    return true;
}

// --- Timer table --------------------------------------------------

namespace
{

// Resolve an existing (pid, hwnd, timer_id) slot index or
// `kWindowTimersMax` if none. Linear scan — N is 32.
u32 FindTimerSlot(u64 pid, WindowHandle hwnd, u32 timer_id)
{
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        const auto& s = g_timers[i];
        if (s.in_use && s.owner_pid == pid && s.hwnd == hwnd && s.timer_id == timer_id)
        {
            return i;
        }
    }
    return kWindowTimersMax;
}

u32 AllocTimerSlot()
{
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        if (!g_timers[i].in_use)
        {
            return i;
        }
    }
    return kWindowTimersMax;
}

} // namespace

bool WindowTimerSet(u64 pid, WindowHandle hwnd, u32 timer_id, u32 interval_ms)
{
    if (pid == 0 || hwnd == kWindowInvalid || !WindowValid(hwnd) || g_windows[hwnd].owner_pid != pid)
    {
        return false;
    }
    // Tick period is 100 Hz — 10 ms per tick, computed in u64 with clamping
    // so interval_ms >= 0xFFFFFFF7 cannot wrap to 0 and wedge the timer.
    const u32 ticks = ComputeTimerIntervalTicks(interval_ms);
    u32 slot = FindTimerSlot(pid, hwnd, timer_id);
    if (slot == kWindowTimersMax)
    {
        // Enforce per-process timer quota so one process cannot exhaust
        // kWindowTimersMax across all other desktop apps.
        u32 owned_timers = 0;
        for (u32 i = 0; i < kWindowTimersMax; ++i)
        {
            if (g_timers[i].in_use && g_timers[i].owner_pid == pid)
            {
                ++owned_timers;
            }
        }
        if (owned_timers >= kMaxTimersPerProcess)
        {
            return false;
        }
        slot = AllocTimerSlot();
        if (slot == kWindowTimersMax)
        {
            return false;
        }
        g_timers[slot].in_use = true;
        g_timers[slot].owner_pid = pid;
        g_timers[slot].owner_tid = 0;
        g_timers[slot].hwnd = hwnd;
        g_timers[slot].timer_id = timer_id;
    }
    g_timers[slot].interval_ticks = ticks;
    g_timers[slot].due_tick = sched::SchedNowTicks() + ticks;
    CadenceKickLocked();
    return true;
}

u32 WindowThreadTimerSet(u64 pid, u64 tid, u32 requested_id, u32 interval_ms)
{
    if (pid == 0 || tid == 0 || interval_ms == 0)
    {
        return 0;
    }
    const u32 ticks = ComputeTimerIntervalTicks(interval_ms);
    // Win32: an id that names an existing thread timer of this process
    // re-arms it; any other id is ignored and a fresh one is chosen.
    u32 slot = (requested_id != 0) ? FindTimerSlot(pid, kWindowInvalid, requested_id) : kWindowTimersMax;
    if (slot != kWindowTimersMax && g_timers[slot].owner_tid != tid)
    {
        // Another thread's timer: Win32 re-arms the timer it names, but
        // its WM_TIMER keeps going to the thread that created it.
        g_timers[slot].interval_ticks = ticks;
        g_timers[slot].due_tick = sched::SchedNowTicks() + ticks;
        CadenceKickLocked();
        return requested_id;
    }
    if (slot == kWindowTimersMax)
    {
        u32 owned_timers = 0;
        for (u32 i = 0; i < kWindowTimersMax; ++i)
        {
            if (g_timers[i].in_use && g_timers[i].owner_pid == pid)
            {
                ++owned_timers;
            }
        }
        if (owned_timers >= kMaxTimersPerProcess)
        {
            return 0;
        }
        slot = AllocTimerSlot();
        if (slot == kWindowTimersMax)
        {
            return 0;
        }
        // Pick an id no live thread timer of this process uses. The
        // table is 32 slots, so at most 32 probes collide.
        u32 id = 0;
        for (u32 probe = 0; probe <= kWindowTimersMax; ++probe)
        {
            u32 candidate = g_thread_timer_next_id;
            g_thread_timer_next_id = (candidate >= 0x7FFFFFFFu) ? 1u : candidate + 1u;
            if (FindTimerSlot(pid, kWindowInvalid, candidate) == kWindowTimersMax)
            {
                id = candidate;
                break;
            }
        }
        if (id == 0)
        {
            return 0;
        }
        g_timers[slot].in_use = true;
        g_timers[slot].owner_pid = pid;
        g_timers[slot].owner_tid = tid;
        g_timers[slot].hwnd = kWindowInvalid;
        g_timers[slot].timer_id = id;
    }
    g_timers[slot].interval_ticks = ticks;
    g_timers[slot].due_tick = sched::SchedNowTicks() + ticks;
    CadenceKickLocked();
    return g_timers[slot].timer_id;
}

bool WindowThreadTimerKill(u64 pid, u32 timer_id)
{
    if (pid == 0 || timer_id == 0)
    {
        return false;
    }
    const u32 slot = FindTimerSlot(pid, kWindowInvalid, timer_id);
    if (slot == kWindowTimersMax)
    {
        return false;
    }
    g_timers[slot].in_use = false;
    return true;
}

void WindowThreadTimerReap(u64 pid, u64 tid)
{
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        auto& s = g_timers[i];
        if (s.in_use && s.hwnd == kWindowInvalid && s.owner_pid == pid && (tid == 0 || s.owner_tid == tid))
        {
            s.in_use = false;
        }
    }
}

bool WindowTimerKill(u64 pid, WindowHandle hwnd, u32 timer_id)
{
    if (hwnd == kWindowInvalid)
    {
        return false; // thread timers go through WindowThreadTimerKill
    }
    const u32 slot = FindTimerSlot(pid, hwnd, timer_id);
    if (slot == kWindowTimersMax)
    {
        return false;
    }
    g_timers[slot].in_use = false;
    return true;
}

void WindowTimerReap(u64 pid, WindowHandle hwnd)
{
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        if (g_timers[i].in_use && g_timers[i].owner_pid == pid && g_timers[i].hwnd == hwnd)
        {
            g_timers[i].in_use = false;
        }
    }
}

void WindowTimerTick(u64 now_ticks)
{
    constexpr u32 kWmTimer = 0x0113;
    bool posted_any = false;
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        auto& s = g_timers[i];
        if (!s.in_use)
            continue;
        u64 pid = s.owner_pid;
        u64 tid = s.owner_tid;
        u32 public_hwnd = 0;
        if (s.hwnd != kWindowInvalid)
        {
            if (!WindowValid(s.hwnd) || g_windows[s.hwnd].owner_pid != s.owner_pid)
            {
                // Target died out from under us — drop the timer.
                s.in_use = false;
                continue;
            }
            pid = g_windows[s.hwnd].owner_pid;
            tid = g_windows[s.hwnd].owner_tid;
            public_hwnd = WindowPublicHandle(s.hwnd);
        }
        if (now_ticks < s.due_tick)
            continue;
        // The next deadline keeps the phase of this one, so a late pass does
        // not stretch the period, and periods missed in a stall are one tick.
        s.due_tick = UiNextDeadline(now_ticks, s.due_tick, s.interval_ticks);
        // At most one WM_TIMER per timer waits in the queue (Win32); a full
        // queue skips this period.
        const WindowMsg queued{public_hwnd, kWmTimer, s.timer_id, 0};
        const GuiTimerPostResult result = GuiMessagePostTimer(pid, tid, queued);
        if (result == GuiTimerPostResult::Posted)
        {
            posted_any = true;
        }
        else if (result == GuiTimerPostResult::Gone && s.hwnd == kWindowInvalid)
        {
            // Thread timer whose task queue was reaped.
            s.in_use = false;
        }
    }
    if (posted_any)
    {
        WindowMsgWakeAll();
    }
}

// --- Parent / child tracking --------------------------------------

void WindowSetParent(WindowHandle h, WindowHandle parent)
{
    if (!WindowValid(h))
    {
        return;
    }
    if (parent != kWindowInvalid && !WindowValid(parent))
    {
        parent = kWindowInvalid;
    }
    g_windows[h].parent = parent;
}

WindowHandle WindowGetParent(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return kWindowInvalid;
    }
    const WindowHandle p = g_windows[h].parent;
    if (p != kWindowInvalid && !WindowValid(p))
    {
        return kWindowInvalid;
    }
    return p;
}

WindowHandle WindowGetRelated(WindowHandle h, WindowRel rel)
{
    // First / Last traverse the z-order. Next / Prev find h in
    // z-order and step by 1. Child returns the first alive
    // window whose parent is h. Owner is treated as parent in
    // v1 (we don't have a separate owner field).
    switch (rel)
    {
    case WindowRel::First:
    {
        for (u32 i = 0; i < g_z_order_count; ++i)
        {
            const WindowHandle w = g_z_order[i];
            if (WindowValid(w))
                return w;
        }
        return kWindowInvalid;
    }
    case WindowRel::Last:
    {
        for (u32 i = g_z_order_count; i > 0; --i)
        {
            const WindowHandle w = g_z_order[i - 1];
            if (WindowValid(w))
                return w;
        }
        return kWindowInvalid;
    }
    case WindowRel::Next:
    case WindowRel::Prev:
    {
        if (!WindowValid(h))
            return kWindowInvalid;
        u32 idx = g_z_order_count;
        for (u32 i = 0; i < g_z_order_count; ++i)
        {
            if (g_z_order[i] == h)
            {
                idx = i;
                break;
            }
        }
        if (idx == g_z_order_count)
            return kWindowInvalid;
        if (rel == WindowRel::Next)
        {
            for (u32 i = idx + 1; i < g_z_order_count; ++i)
            {
                if (WindowValid(g_z_order[i]))
                    return g_z_order[i];
            }
        }
        else
        {
            for (u32 i = idx; i > 0; --i)
            {
                if (WindowValid(g_z_order[i - 1]))
                    return g_z_order[i - 1];
            }
        }
        return kWindowInvalid;
    }
    case WindowRel::Child:
    {
        if (!WindowValid(h))
            return kWindowInvalid;
        for (u32 i = 0; i < g_window_count; ++i)
        {
            if (WindowValid(i) && g_windows[i].parent == h)
                return static_cast<WindowHandle>(i);
        }
        return kWindowInvalid;
    }
    case WindowRel::Owner:
        return WindowGetParent(h);
    default:
        return kWindowInvalid;
    }
}

// --- Keyboard focus -----------------------------------------------

void WindowSetFocus(WindowHandle h)
{
    constexpr u32 kWmKillFocus = 0x0008;
    constexpr u32 kWmSetFocus = 0x0007;
    const WindowHandle prev = g_focus_hwnd;
    if (h != kWindowInvalid && !WindowValid(h))
    {
        return;
    }
    if (prev == h)
    {
        return;
    }
    const bool prev_valid = (prev != kWindowInvalid && WindowValid(prev));
    const bool h_valid = (h != kWindowInvalid);
    const bool same_owner = (prev_valid && h_valid && g_windows[prev].owner_pid != 0 &&
                             g_windows[prev].owner_pid == g_windows[h].owner_pid);
    if (prev_valid)
    {
        WindowPostMessage(prev, kWmKillFocus, same_owner ? WindowPublicHandle(h) : 0, 0);
    }
    g_focus_hwnd = h;
    if (h_valid)
    {
        WindowPostMessage(h, kWmSetFocus, same_owner ? WindowPublicHandle(prev) : 0, 0);
        duetos::i18n::UiNotifyWindowFocused(WindowPublicHandle(h), static_cast<i32>(g_windows[h].chrome.x) + 8,
                                            static_cast<i32>(g_windows[h].chrome.y) + 32, 16u, 0u,
                                            /*emit_audio_cue_now=*/false);
    }
    else
    {
        duetos::i18n::UiNotifyWindowFocused(0u, 0, 0, 16u, 0u, /*emit_audio_cue_now=*/false);
    }
}

WindowHandle WindowGetFocus()
{
    if (g_focus_hwnd != kWindowInvalid && !WindowValid(g_focus_hwnd))
    {
        g_focus_hwnd = kWindowInvalid;
    }
    return g_focus_hwnd;
}

// --- Caret --------------------------------------------------------

namespace
{

void CaretChanged(bool restart_phase)
{
    g_caret_moved_tick = sched::SchedNowTicks();
    if (restart_phase)
    {
        g_caret_phase_start_ms = g_caret_moved_tick * kUiMsPerTick;
    }
    CadenceKickLocked();
}

} // namespace

void WindowCaretCreate(WindowHandle owner, u32 w, u32 h)
{
    g_caret.owner = owner;
    g_caret.w = (w == 0) ? 1 : w;
    g_caret.h = (h == 0) ? 12 : h;
    g_caret.visible = true;
    g_caret.shown = false;
    CaretChanged(true);
}

void WindowCaretDestroy()
{
    g_caret.visible = false;
    g_caret.shown = false;
    g_caret.owner = kWindowInvalid;
    CaretChanged(false);
}

void WindowCaretSetPos(u32 x, u32 y)
{
    g_caret.x = x;
    g_caret.y = y;
    CaretChanged(true);
}

void WindowCaretShow(bool shown)
{
    g_caret.shown = shown;
    CaretChanged(shown);
}

u32 WindowCaretGetBlinkTime()
{
    return g_caret_blink_ms;
}

bool WindowCaretSetBlinkTime(u32 msec)
{
    if (!CaretBlinkTimeValid(msec))
        return false;
    g_caret_blink_ms = msec;
    CaretChanged(true);
    return true;
}

const Caret& WindowCaretGet()
{
    return g_caret;
}

namespace
{

// Tick of the caret's next visible change, or kUiNoDeadline.
u64 CaretNextDue(u64 now_ticks)
{
    u32 x = 0, y = 0, w = 0, h = 0;
    const bool live = CaretLiveRect(&x, &y, &w, &h);
    const CaretPaint& p = g_caret_paint;
    if (live != p.valid || (live && (x != p.x || y != p.y || w != p.w || h != p.h)))
    {
        // Moved, shown or hidden since the last compose.
        const u64 settled = g_caret_moved_tick + kCaretSettleTicks;
        return (settled > now_ticks) ? settled : now_ticks;
    }
    if (!live)
    {
        return kUiNoDeadline;
    }
    const u64 now_ms = now_ticks * kUiMsPerTick;
    if (p.on != CaretBlinkVisibleAt(now_ms, g_caret_phase_start_ms, g_caret_blink_ms))
    {
        return now_ticks;
    }
    const u32 interval = CaretBlinkCompositorIntervalMs(g_caret_blink_ms);
    if (interval == 0)
    {
        return kUiNoDeadline; // INFINITE: solid
    }
    return (UiNextDeadline(now_ms, g_caret_phase_start_ms, interval) + kUiMsPerTick - 1) / kUiMsPerTick;
}

} // namespace

bool WindowCaretTick(u64 now_ticks)
{
    if (CaretNextDue(now_ticks) > now_ticks)
    {
        return false;
    }
    u32 x = 0, y = 0, w = 0, h = 0;
    const CaretPaint& p = g_caret_paint;
    if (!p.valid || !p.direct || !CaretLiveRect(&x, &y, &w, &h) || x != p.x || y != p.y || w != p.w || h != p.h)
    {
        return true;
    }
    return !CaretFlipDirect(!p.on);
}

u64 WindowCadenceNextDue(u64 now_ticks, bool desktop_visible)
{
    u64 due = kUiNoDeadline;
    for (u32 i = 0; i < kWindowTimersMax; ++i)
    {
        if (g_timers[i].in_use)
        {
            due = UiEarlier(due, g_timers[i].due_tick);
        }
    }
    if (AnyWindowAnimating())
    {
        due = UiEarlier(due, now_ticks + 1);
    }
    // Nothing below can be drawn while another surface owns the screen; the
    // compose that ends that state kicks this schedule.
    g_cadence_desktop_hidden = !desktop_visible;
    if (desktop_visible)
    {
        due = UiEarlier(due, CaretNextDue(now_ticks));
        due = UiEarlier(due, g_tooltip_due_tick);
        if (QuakeShellAnimating())
        {
            due = UiEarlier(due, now_ticks + 1);
        }
    }
    return due;
}

bool WindowCadenceStep(u64 now_ticks, bool desktop_visible)
{
    WindowTimerTick(now_ticks);
    const bool tween = WindowAnimateAdvance(now_ticks);
    if (!desktop_visible)
    {
        return false;
    }
    if (tween || QuakeShellAnimating() || now_ticks >= g_tooltip_due_tick)
    {
        return true; // the compose repaints the caret as well
    }
    return WindowCaretTick(now_ticks);
}

void WindowCadenceKick()
{
    CadenceKickLocked();
}

u64 WindowCadenceSequence()
{
    return __atomic_load_n(&g_cadence_sequence, __ATOMIC_ACQUIRE);
}

void WindowCadenceWait(u64 observed_sequence, u64 ticks)
{
    (void)sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_cadence_wq, &g_cadence_sequence,
                                                                     observed_sequence, ticks);
}

// --- Per-window user-data longs + dirty region --------------------

u64 WindowGetLong(WindowHandle h, u32 index)
{
    if (!WindowValid(h) || index >= kWinLongSlots)
    {
        return 0;
    }
    return g_windows[h].longs[index];
}

u64 WindowSetLong(WindowHandle h, u32 index, u64 value)
{
    if (!WindowValid(h) || index >= kWinLongSlots)
    {
        return 0;
    }
    const u64 prev = g_windows[h].longs[index];
    g_windows[h].longs[index] = value;
    return prev;
}

void WindowInvalidate(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].dirty = true;
}

void WindowValidate(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].dirty = false;
}

bool WindowIsDirty(WindowHandle h)
{
    return WindowValid(h) && g_windows[h].dirty;
}

u32 WindowDrainPaints()
{
    constexpr u32 kWmPaint = 0x000F;
    u32 posted = 0;
    for (u32 i = 0; i < g_window_count; ++i)
    {
        if (!g_windows[i].alive || !g_windows[i].dirty)
            continue;
        if (g_windows[i].owner_pid == 0)
        {
            // Kernel-owned windows don't have PE pumps — clear
            // without posting so the flag doesn't accumulate
            // forever (the boot apps paint via content_fn on
            // every compose).
            g_windows[i].dirty = false;
            continue;
        }
        // wParam = HDC (0 in v1), lParam = dirty-rect pointer
        // (0 since whole-client dirty is the only mode). The
        // BeginPaint path on the user side will produce the HDC.
        WindowPostMessage(static_cast<WindowHandle>(i), kWmPaint, 0, 0);
        g_windows[i].dirty = false;
        ++posted;
    }
    return posted;
}

bool WindowShowDesktopToggle()
{
    if (g_show_desktop_active)
    {
        // Restore phase: re-show every window in the snapshot
        // mask that's still alive. Windows the user closed
        // during the "showing desktop" interval drop off the
        // mask implicitly (their slot may still be alive but
        // we honor whatever the visible-flag logic decides;
        // restoring "visible" on a dead window is a no-op).
        for (u32 i = 0; i < g_window_count && i < 32; ++i)
        {
            if ((g_show_desktop_mask & (1u << i)) == 0)
                continue;
            if (!g_windows[i].alive)
                continue;
            g_windows[i].visible = true;
        }
        g_show_desktop_mask = 0;
        g_show_desktop_active = false;
        return false;
    }
    // Activate phase: snapshot which windows are currently
    // visible, then hide them all. The mask is bounded to 32
    // bits; if kMaxWindows ever grows past that the snapshot
    // gets truncated and the extra-slot windows stay hidden
    // until reopened — kMaxWindows is 16 today so we have
    // headroom.
    g_show_desktop_mask = 0;
    bool any_alive = false;
    for (u32 i = 0; i < g_window_count && i < 32; ++i)
    {
        if (!g_windows[i].alive)
            continue;
        any_alive = true;
        if (g_windows[i].visible)
        {
            g_show_desktop_mask |= (1u << i);
            g_windows[i].visible = false;
        }
    }
    if (!any_alive)
    {
        // Nothing to hide — leave the toggle in its inactive
        // state so the next click triggers a fresh snapshot.
        return false;
    }
    g_show_desktop_active = true;
    return true;
}

bool WindowShowDesktopActive()
{
    return g_show_desktop_active;
}

void WindowResizeTo(WindowHandle h, u32 w, u32 hgt)
{
    if (!WindowValid(h))
    {
        return;
    }
    const auto info = FramebufferGet();
    const u32 fb_w = info.width ? info.width : 1024;
    const u32 fb_h = info.height ? info.height : 768;
    auto& c = g_windows[h].chrome;
    if (w > 0)
    {
        if (w > fb_w)
            w = fb_w;
        if (c.x + w > fb_w)
        {
            c.x = (fb_w > w) ? fb_w - w : 0;
        }
        c.w = w;
    }
    if (hgt > 0)
    {
        if (hgt > fb_h)
            hgt = fb_h;
        if (c.y + hgt > fb_h)
        {
            c.y = (fb_h > hgt) ? fb_h - hgt : 0;
        }
        c.h = hgt;
    }
    if (w > 0 || hgt > 0)
    {
        g_windows[h].maximized = false;
        g_windows[h].snapped = false;
    }
}

void WindowSetRequestedCursorShape(WindowHandle h, u8 shape)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].requested_cursor = shape;
    g_windows[h].requested_cursor_set = true;
}

void WindowClearRequestedCursorShape(WindowHandle h)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].requested_cursor_set = false;
    g_windows[h].requested_cursor = 0;
}

bool WindowGetRequestedCursorShape(WindowHandle h, u8* shape_out)
{
    if (!WindowValid(h) || !g_windows[h].requested_cursor_set)
    {
        return false;
    }
    if (shape_out != nullptr)
    {
        *shape_out = g_windows[h].requested_cursor;
    }
    return true;
}

u8 WindowClassifyAbi(WindowHandle h)
{
    return ClassifyWindowAbiLocked(h);
}

u32 WindowDesktopTopReserve()
{
    return ShellTopStripHeight();
}

void DesktopApplyBspTiling()
{
    const SnapRect wa = CurrentWorkAreaRect();
    const BspWorkArea bsp_wa{wa.x, wa.y, wa.w, wa.h};
    u32 visible_handles[kBspMaxTiledWindows]{};
    u32 count = 0u;

    u32 managed[kBspMaxWindows]{};
    const u32 managed_count = g_bsp_mgr.CollectActiveWorkspaceWindows(managed, kBspMaxWindows);
    for (u32 i = 0u; i < managed_count && count < kBspMaxTiledWindows; ++i)
    {
        const WindowHandle h = static_cast<WindowHandle>(managed[i]);
        if (!WindowValid(h) || !g_windows[h].visible)
        {
            continue;
        }
        if (WindowTabsIsGrouped(managed[i]) && !WindowTabsIsActiveTab(managed[i]))
        {
            continue;
        }
        visible_handles[count++] = managed[i];
    }
    for (u32 i = 0u; i < g_z_order_count && count < kBspMaxTiledWindows; ++i)
    {
        const WindowHandle h = g_z_order[i];
        const u32 raw = static_cast<u32>(h);
        if (!WindowValid(h) || !g_windows[h].visible || g_windows[h].no_focus_fallback ||
            !BspWindowVisibleOnCurrentWorkspace(h))
        {
            continue;
        }
        if (WindowTabsIsGrouped(raw) && !WindowTabsIsActiveTab(raw))
        {
            continue;
        }
        bool seen = false;
        for (u32 j = 0u; j < count; ++j)
        {
            if (visible_handles[j] == raw)
            {
                seen = true;
                break;
            }
        }
        if (!seen)
        {
            visible_handles[count++] = raw;
        }
    }

    if (count == 0u)
    {
        return;
    }

    BspSlotOut slots[kBspMaxTiledWindows]{};
    const u32 placed = ComputeBspLayout(bsp_wa, visible_handles, count, g_bsp_mgr.GapPx(), slots, kBspMaxTiledWindows,
                                        g_bsp_mgr.RatioPermille());
    for (u32 i = 0u; i < placed; ++i)
    {
        const WindowHandle h = static_cast<WindowHandle>(slots[i].handle);
        if (!WindowValid(h))
        {
            continue;
        }
        FinishNonMinimizeAnimation(g_windows[h]);
        g_windows[h].maximized = false;
        g_windows[h].snapped = false;
        g_windows[h].chrome.x = slots[i].rect.x;
        g_windows[h].chrome.y = slots[i].rect.y;
        g_windows[h].chrome.w = slots[i].rect.w;
        g_windows[h].chrome.h = slots[i].rect.h;
        g_windows[h].dirty = true;
    }
}

namespace
{

// A resolution on trial (widget.h DesktopLayoutHoldBegin): every window as
// it was before, by window slot, and the geometry that layout belongs to.
// Written under CompositorLock. A session save reads the flag, the epoch and
// the `before` rectangles without it (DesktopLayoutHoldBounds).
constinit WindowTrialHold g_layout_hold[kMaxWindows] = {};
constinit u32 g_layout_hold_fb_w = 0;
constinit u32 g_layout_hold_fb_h = 0;
constinit u8 g_layout_hold_active = 0;
// Counts like a sequence lock: odd while a hold is beginning or ending, two
// more once it has (DesktopLayoutHoldEpoch).
constinit u32 g_layout_hold_epoch = 0;
// Set by every relayout, taken by the mouse reader (DesktopRelayoutTakeHappened).
constinit bool g_relayout_happened = false;

WindowLayout WindowLayoutOf(const RegisteredWindow& w)
{
    const bool placed = w.maximized || w.snapped;
    return WindowLayout{
        w.maximized ? WindowPlacement::Maximized : (w.snapped ? WindowPlacement::Snapped : WindowPlacement::Normal),
        SnapRect{w.chrome.x, w.chrome.y, w.chrome.w, w.chrome.h},
        (placed && w.saved_w != 0u && w.saved_h != 0u) ? SnapRect{w.saved_x, w.saved_y, w.saved_w, w.saved_h}
                                                       : SnapRect{0u, 0u, 0u, 0u}};
}

// Rectangles only: a layout is given back to a window whose placement
// (maximized, snapped) did not change meanwhile.
void WindowLayoutPut(RegisteredWindow& w, const WindowLayout& layout)
{
    if (!SnapRectEquals(SnapRect{w.chrome.x, w.chrome.y, w.chrome.w, w.chrome.h}, layout.rect))
    {
        w.chrome.x = layout.rect.x;
        w.chrome.y = layout.rect.y;
        w.chrome.w = layout.rect.w;
        w.chrome.h = layout.rect.h;
        w.dirty = true;
    }
    if (layout.restore.w != 0u)
    {
        w.saved_x = layout.restore.x;
        w.saved_y = layout.restore.y;
        w.saved_w = layout.restore.w;
        w.saved_h = layout.restore.h;
    }
}

// DesktopRelayoutAfterModeChange for a `fb_w` x `fb_h` screen. The size is
// a parameter so the boot self-test can run the whole relayout on a boot
// that has no framebuffer (the CI smoke).
void RelayoutDesktopForGeometry(u32 fb_w, u32 fb_h, u32 old_fb_w, u32 old_fb_h)
{
    // Dock first: it only re-anchors when it is painted, and hit-tests
    // between now and the next compose must already see the new position.
    // Gadgets and desktop icons derive their place from the framebuffer
    // and the taskbar on every paint, so they follow without help.
    TaskbarReanchor();
    const SnapRect new_wa = WorkAreaRectFor(fb_w, fb_h);
    const SnapRect old_wa =
        (old_fb_w != 0u && old_fb_h != 0u) ? WorkAreaRectFor(old_fb_w, old_fb_h) : SnapRect{0u, 0u, 0u, 0u};
    // A resolution on trial: on the way back to the screen it began on, the
    // windows get their old places instead of a second one-way fit.
    const bool hold_active = DesktopLayoutHoldActive();
    const bool back_home = hold_active && fb_w == g_layout_hold_fb_w && fb_h == g_layout_hold_fb_h;

    for (u32 h = 0u; h < kMaxWindows; ++h)
    {
        RegisteredWindow& w = g_windows[h];
        if (!w.alive)
        {
            continue;
        }
        // Land any tween first: its start and target rects were computed
        // for the old screen. A minimize tween ends hidden, back on its
        // pre-minimize rect, which is the rect that needs fitting.
        for (u32 step = 0u; step < 256u && w.anim_active; ++step)
        {
            if (!WindowAnimateStepOne(w))
            {
                break;
            }
        }

        const WindowLayout was = WindowLayoutOf(w);
        const WindowPlacement placement =
            w.maximized ? WindowPlacement::Maximized : (w.snapped ? WindowPlacement::Snapped : WindowPlacement::Normal);
        const SnapRect cur{w.chrome.x, w.chrome.y, w.chrome.w, w.chrome.h};
        const SnapRect next = ComputeWindowRefit(placement, cur, old_wa, new_wa, fb_w, fb_h);
        if (!SnapRectEquals(cur, next))
        {
            w.chrome.x = next.x;
            w.chrome.y = next.y;
            w.chrome.w = next.w;
            w.chrome.h = next.h;
            w.dirty = true;
        }
        // The rect Restore goes back to has to be on the new screen too.
        if ((w.maximized || w.snapped) && w.saved_w != 0u && w.saved_h != 0u)
        {
            const SnapRect saved =
                ComputeWindowRefit(WindowPlacement::Normal, SnapRect{w.saved_x, w.saved_y, w.saved_w, w.saved_h},
                                   old_wa, new_wa, fb_w, fb_h);
            w.saved_x = saved.x;
            w.saved_y = saved.y;
            w.saved_w = saved.w;
            w.saved_h = saved.h;
        }
        if (hold_active)
        {
            WindowLayout before{};
            if (!back_home)
            {
                WindowTrialHoldNote(g_layout_hold[h], w.generation, was, WindowLayoutOf(w));
            }
            else if (WindowTrialHoldGiveBack(g_layout_hold[h], w.generation, was, &before))
            {
                WindowLayoutPut(w, before);
            }
        }
    }
    if (back_home)
    {
        DesktopLayoutHoldDrop();
    }
    if (g_bsp_mgr.IsAutoBspEnabled())
    {
        DesktopApplyBspTiling();
    }

    // Transient surfaces anchored at coordinates of the old screen. The
    // flyouts keep the point they were opened at and never clamp: left
    // open, one could sit outside a smaller screen and still take Esc.
    g_snap_popover = {};
    g_tooltip_widget = kWidgetInvalid;
    g_tooltip_is_taskbar = false; // the taskbar tooltip has its own state
    g_tooltip_text[0] = '\0';
    if (MenuIsOpen())
    {
        MenuClose();
    }
    // These keep the anchor they were opened at. The tray flyout's close is
    // the Control Center's too.
    if (TrayFlyoutIsOpen())
    {
        TrayFlyoutClose();
    }
    // The dock moved from under the pointer; only a mouse packet over the
    // chevron lights it again.
    TaskbarChevronSetHover(false);
    if (CalendarIsOpen())
    {
        CalendarClose();
    }
    if (NetPanelCurrentMode() != NetPanelMode::Closed)
    {
        NetPanelClose();
    }
    if (VolumeFlyoutIsOpen())
    {
        VolumeFlyoutClose();
    }
    // The on-screen keyboard moved with the screen; the key it had
    // highlighted is not under the pointer any more.
    OskClearHover();
    // A screen that shrank can leave the pointer outside it.
    CursorMove(0, 0);
    // Rectangles latched before this point are for the old screen.
    g_relayout_happened = true;
}

} // namespace

bool DesktopRelayoutTakeHappened()
{
    const bool happened = g_relayout_happened;
    g_relayout_happened = false;
    return happened;
}

void DesktopLayoutHoldBegin()
{
    if (DesktopLayoutHoldActive() || !FramebufferAvailable())
    {
        return;
    }
    const auto info = FramebufferGet();
    __atomic_fetch_add(&g_layout_hold_epoch, 1u, __ATOMIC_SEQ_CST); // odd: the table is being written
    g_layout_hold_fb_w = info.width;
    g_layout_hold_fb_h = info.height;
    for (u32 h = 0u; h < kMaxWindows; ++h)
    {
        RegisteredWindow& w = g_windows[h];
        g_layout_hold[h] = WindowTrialHold{};
        if (!w.alive)
        {
            continue;
        }
        // The relayout lands a running tween before it looks at the window;
        // the hold must remember the same rectangle.
        for (u32 step = 0u; step < 256u && w.anim_active; ++step)
        {
            if (!WindowAnimateStepOne(w))
            {
                break;
            }
        }
        WindowTrialHoldTake(g_layout_hold[h], w.generation, WindowLayoutOf(w));
    }
    __atomic_store_n(&g_layout_hold_active, static_cast<u8>(1), __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&g_layout_hold_epoch, 1u, __ATOMIC_SEQ_CST); // even: whole, and in force
}

void DesktopLayoutHoldDrop()
{
    // Only the holder of CompositorLock writes the flag.
    if (!DesktopLayoutHoldActive())
    {
        return;
    }
    // Odd before the flag goes: a reader that has one window from the hold
    // and finds the next one no longer in it sees the epoch moved, however
    // long this task takes to get to the last line.
    __atomic_fetch_add(&g_layout_hold_epoch, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_layout_hold_active, static_cast<u8>(0), __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&g_layout_hold_epoch, 1u, __ATOMIC_SEQ_CST);
}

u32 DesktopLayoutHoldEpoch()
{
    return __atomic_load_n(&g_layout_hold_epoch, __ATOMIC_SEQ_CST);
}

bool DesktopLayoutHoldBounds(WindowHandle h, u32* x_out, u32* y_out, u32* w_out, u32* h_out)
{
    if (!DesktopLayoutHoldActive() || h >= kMaxWindows)
    {
        return false;
    }
    const WindowTrialHold& hold = g_layout_hold[h];
    const RegisteredWindow& w = g_windows[h];
    // A window opened during the trial has no earlier place.
    if (!hold.held || !w.alive || hold.generation != w.generation)
    {
        return false;
    }
    *x_out = hold.before.rect.x;
    *y_out = hold.before.rect.y;
    *w_out = hold.before.rect.w;
    *h_out = hold.before.rect.h;
    return true;
}

bool DesktopLayoutHoldActive()
{
    return __atomic_load_n(&g_layout_hold_active, __ATOMIC_ACQUIRE) != 0;
}

void DesktopRelayoutAfterModeChange(u32 old_fb_w, u32 old_fb_h)
{
    if (!FramebufferAvailable())
    {
        return;
    }
    const auto info = FramebufferGet();
    RelayoutDesktopForGeometry(info.width, info.height, old_fb_w, old_fb_h);
}

// Boot self-test: three scratch windows laid out for a screen twice the
// size (one normal with a tween still running towards the far corner, one
// maximized, one snapped to the left half), then the relayout for the
// smaller screen. The pure geometry has its own host test
// (test_window_refit.cpp); this is the wiring around it: tweens landed,
// placement flags honoured, restore bounds fitted.
void DesktopRelayoutSelfTest()
{
    using duetos::arch::SerialWrite;

    // The live screen when there is one (so no real window is disturbed:
    // they already fit it), else a synthetic one.
    const auto info = FramebufferGet();
    const bool live = FramebufferAvailable() && info.width >= 640u && info.height >= 480u;
    const u32 new_w = live ? info.width : 1024u;
    const u32 new_h = live ? info.height : 768u;
    const u32 old_w = new_w * 2u;
    const u32 old_h = new_h * 2u;
    const SnapRect old_wa = WorkAreaRectFor(old_w, old_h);
    const SnapRect new_wa = WorkAreaRectFor(new_w, new_h);

    // Every other window gets its rectangles back afterwards: without a
    // framebuffer the synthetic screen may be smaller than what they were
    // laid out for.
    struct KeptRects
    {
        u32 x, y, w, h, saved_x, saved_y, saved_w, saved_h;
    };
    static KeptRects kept[kMaxWindows];
    for (u32 h = 0u; h < kMaxWindows; ++h)
    {
        const RegisteredWindow& w = g_windows[h];
        kept[h] = KeptRects{w.chrome.x, w.chrome.y, w.chrome.w, w.chrome.h, w.saved_x, w.saved_y, w.saved_w, w.saved_h};
    }
    const WindowHandle saved_active = g_active_window;

    WindowChrome chrome{};
    chrome.w = 300u;
    chrome.h = 200u;
    chrome.title_height = 18u;
    const WindowHandle normal = WindowRegister(chrome, "relayout-selftest-normal");
    const WindowHandle maxed = WindowRegister(chrome, "relayout-selftest-max");
    const WindowHandle snap = WindowRegister(chrome, "relayout-selftest-snap");
    const bool fixtures = normal != kWindowInvalid && maxed != kWindowInvalid && snap != kWindowInvalid;
    const char* fail_message = nullptr;
    u32 fail_code = 0u;

    if (!fixtures)
    {
        fail_code = 0x760u;
        fail_message = "[desktop-relayout-selftest] FAIL could not register scratch windows";
    }
    else
    {
        const auto place = [](WindowHandle h, const SnapRect& r)
        {
            RegisteredWindow& w = g_windows[h];
            // Keeps the closed scratch slot reusable (a native-raw slot
            // retires for good, and there are only kMaxWindows of them).
            w.ring3_generation = true;
            w.anim_active = false;
            w.chrome.x = r.x;
            w.chrome.y = r.y;
            w.chrome.w = r.w;
            w.chrome.h = r.h;
        };
        // Normal: on the old screen, tweening to its far corner.
        const SnapRect far_corner{old_wa.x + old_wa.w - 300u, old_wa.y + old_wa.h - 200u, 300u, 200u};
        place(normal, SnapRect{old_wa.x + 40u, old_wa.y + 40u, 300u, 200u});
        WindowAnimate(normal, far_corner.x, far_corner.y, far_corner.w, far_corner.h, kWindowAnimDefaultTicks);
        const bool tween_started = g_windows[normal].anim_active;
        // Maximized on the old screen; Restore would go to the far corner.
        place(maxed, old_wa);
        g_windows[maxed].maximized = true;
        g_windows[maxed].snapped = false;
        g_windows[maxed].saved_x = far_corner.x;
        g_windows[maxed].saved_y = far_corner.y;
        g_windows[maxed].saved_w = far_corner.w;
        g_windows[maxed].saved_h = far_corner.h;
        // Snapped to the left half of the old work area.
        place(snap, SnapRect{old_wa.x, old_wa.y, old_wa.w / 2u, old_wa.h});
        g_windows[snap].snapped = true;
        g_windows[snap].maximized = false;
        g_windows[snap].saved_x = far_corner.x;
        g_windows[snap].saved_y = far_corner.y;
        g_windows[snap].saved_w = far_corner.w;
        g_windows[snap].saved_h = far_corner.h;

        // A menu somebody waits for (a Win32 TrackPopupMenu call has no
        // timeout) is open across the change. The relayout closes it, and
        // the menu must tell the waiter, once.
        static constinit u32 s_waited_menu_cancels = 0;
        static const MenuItem kWaitedMenu[] = {{"relayout-selftest", 1u, 0u, nullptr, 0u}};
        constexpr u32 kWaitedMenuCtx = 0x52454C59u; // 'RELY'
        s_waited_menu_cancels = 0;
        MenuOpen(kWaitedMenu, 1u, 8u, 8u, kWaitedMenuCtx);
        const bool waited_menu_open = MenuIsOpen();
        MenuSetCancelNotify(
            [](u32 context)
            {
                if (context == kWaitedMenuCtx)
                {
                    ++s_waited_menu_cancels;
                }
            });

        RelayoutDesktopForGeometry(new_w, new_h, old_w, old_h);
        const bool waited_menu_told = !waited_menu_open || (s_waited_menu_cancels == 1u && !MenuIsOpen());
        if (waited_menu_open)
        {
            SerialWrite("[desktop-relayout-selftest] waited-menu leg ran\n");
        }

        const auto inside = [&new_wa](u32 x, u32 y, u32 w, u32 h)
        {
            return x >= new_wa.x && y >= new_wa.y && static_cast<u64>(x) + w <= static_cast<u64>(new_wa.x) + new_wa.w &&
                   static_cast<u64>(y) + h <= static_cast<u64>(new_wa.y) + new_wa.h;
        };
        const WindowChrome& n = g_windows[normal].chrome;
        const WindowChrome& m = g_windows[maxed].chrome;
        const WindowChrome& sn = g_windows[snap].chrome;
        if (!tween_started)
        {
            fail_code = 0x761u;
            fail_message = "[desktop-relayout-selftest] FAIL fixture: the tween did not start";
        }
        else if (g_windows[normal].anim_active || g_windows[maxed].anim_active || g_windows[snap].anim_active)
        {
            fail_code = 0x762u;
            fail_message = "[desktop-relayout-selftest] FAIL a tween for the old screen is still running";
        }
        else if (!inside(n.x, n.y, n.w, n.h) || n.w != 300u || n.h != 200u)
        {
            fail_code = 0x763u;
            fail_message = "[desktop-relayout-selftest] FAIL normal window not moved into the work area at its size";
        }
        else if (m.x != new_wa.x || m.y != new_wa.y || m.w != new_wa.w || m.h != new_wa.h ||
                 !g_windows[maxed].maximized)
        {
            fail_code = 0x764u;
            fail_message = "[desktop-relayout-selftest] FAIL maximized window does not fill the new work area";
        }
        else if (!inside(g_windows[maxed].saved_x, g_windows[maxed].saved_y, g_windows[maxed].saved_w,
                         g_windows[maxed].saved_h) ||
                 !inside(g_windows[snap].saved_x, g_windows[snap].saved_y, g_windows[snap].saved_w,
                         g_windows[snap].saved_h))
        {
            fail_code = 0x765u;
            fail_message = "[desktop-relayout-selftest] FAIL restore bounds left outside the new work area";
        }
        else if (sn.x != new_wa.x || sn.y != new_wa.y || sn.h != new_wa.h || sn.w + 1u < new_wa.w / 2u ||
                 sn.w > new_wa.w / 2u + 1u || !g_windows[snap].snapped)
        {
            fail_code = 0x766u;
            fail_message = "[desktop-relayout-selftest] FAIL snapped window lost its half of the work area";
        }
        else if (!waited_menu_told)
        {
            fail_code = 0x767u;
            fail_message = "[desktop-relayout-selftest] FAIL the relayout closed a menu and its waiter was not told";
        }
    }

    const WindowHandle scratch[] = {normal, maxed, snap};
    for (const WindowHandle h : scratch)
    {
        if (WindowValid(h))
        {
            g_windows[h].ring3_generation = true;
            WindowClose(h);
        }
    }
    for (u32 h = 0u; h < kMaxWindows; ++h)
    {
        if (h == normal || h == maxed || h == snap)
        {
            continue;
        }
        RegisteredWindow& w = g_windows[h];
        w.chrome.x = kept[h].x;
        w.chrome.y = kept[h].y;
        w.chrome.w = kept[h].w;
        w.chrome.h = kept[h].h;
        w.saved_x = kept[h].saved_x;
        w.saved_y = kept[h].saved_y;
        w.saved_w = kept[h].saved_w;
        w.saved_h = kept[h].saved_h;
    }
    g_active_window = saved_active;

    if (fail_message != nullptr)
    {
        SerialWrite(fail_message);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, fail_code);
        return;
    }
    SerialWrite(live ? "[desktop-relayout-selftest] PASS (live geometry)\n"
                     : "[desktop-relayout-selftest] PASS (synthetic 1024x768)\n");
}

gpu::DisplaySetModeResult DesktopSetResolution(u32 width, u32 height, bool* out_frame_lost)
{
    const auto before = FramebufferGet();
    const gpu::DisplaySetModeResult result = gpu::DisplaySetModeDetailed(width, height);
    // Compared against the live framebuffer, not derived from `result`: a
    // failed switch can still end on another geometry than it started on.
    const auto after = FramebufferGet();
    const bool changed = after.width != before.width || after.height != before.height;
    if (changed)
    {
        // Black until somebody paints, whoever that is and whenever: a new
        // virtio-gpu backing holds whatever its frames held, and other
        // adapters may keep the old picture, now at the wrong pitch. (Bochs
        // clears its memory with the switch.) The compose buffers are gone,
        // so this goes to the live surface.
        FramebufferClear(0x00000000u);
        FramebufferPresent();
        DesktopRelayoutAfterModeChange(before.width, before.height);
    }
    if (out_frame_lost != nullptr)
    {
        *out_frame_lost = changed || result == gpu::DisplaySetModeResult::kRecoveredPrior ||
                          result == gpu::DisplaySetModeResult::kFailedFrameLost;
    }
    return result;
}

void DesktopSetActiveWorkspace(u32 ws)
{
    if (ws >= kBspMaxWorkspaces)
    {
        return;
    }
    if (!g_bsp_mgr.SetActiveWorkspace(static_cast<u8>(ws)))
    {
        return;
    }
    g_snap_popover = {};
    TopStripSetActiveWorkspace(ws);
    WindowHandle top = kWindowInvalid;
    for (u32 i = g_z_order_count; i > 0u; --i)
    {
        const WindowHandle h = g_z_order[i - 1u];
        if (!WindowValid(h) || !g_windows[h].visible || g_windows[h].no_focus_fallback ||
            !BspWindowVisibleOnCurrentWorkspace(h))
        {
            continue;
        }
        if (WindowTabsIsGrouped(static_cast<u32>(h)) && !WindowTabsIsActiveTab(static_cast<u32>(h)))
        {
            continue;
        }
        top = h;
        break;
    }
    g_active_window = top;
    if (g_bsp_mgr.IsAutoBspEnabled())
    {
        DesktopApplyBspTiling();
    }
}

u32 DesktopActiveWorkspace()
{
    return static_cast<u32>(g_bsp_mgr.ActiveWorkspace());
}

bool DesktopMoveWindowToWorkspace(WindowHandle h, u32 ws)
{
    if (!WindowValid(h) || ws >= kBspMaxWorkspaces)
    {
        return false;
    }
    const bool ok = g_bsp_mgr.SetWindowWorkspace(static_cast<u32>(h), static_cast<u8>(ws));
    if (ok && g_bsp_mgr.IsAutoBspEnabled())
    {
        DesktopApplyBspTiling();
    }
    return ok;
}

void DesktopSetWindowPinned(WindowHandle h, bool pinned)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_windows[h].pinned = pinned;
    (void)g_bsp_mgr.SetWindowPinned(static_cast<u32>(h), pinned);
}

void DesktopToggleBspTiling()
{
    const bool enabled = g_bsp_mgr.ToggleAutoBsp();
    ShellStyleConfig s = ShellStyleCurrent();
    s.tiling_mode = enabled ? ShellTilingMode::AutoBsp : ShellTilingMode::Floating;
    ShellStyleSet(s);
    TopStripSetTilingMode(enabled);
    if (enabled)
    {
        DesktopApplyBspTiling();
    }
}

bool DesktopWindowPointInTabAddBox(WindowHandle h, u32 cx, u32 cy)
{
    if (!WindowValid(h) || !IsDuetAeroTheme(ThemeCurrentId()))
    {
        return false;
    }
    const u32 eff_tbh = EffectiveTitleHeight(g_windows[h].chrome);
    const AeroTitlebarButtonRects btns =
        ComputeAeroTitlebarButtons(g_windows[h].chrome.x, g_windows[h].chrome.y, g_windows[h].chrome.w, eff_tbh, false);
    return btns.present && btns.tab_add_present && btns.tab_add.Contains(cx, cy);
}

namespace
{
void CopyWindowRectOnly(WindowChrome& dst, const WindowChrome& src)
{
    dst.x = src.x;
    dst.y = src.y;
    dst.w = src.w;
    dst.h = src.h;
}
} // namespace

bool DesktopWindowTabGroupAttachNext(WindowHandle host)
{
    if (!WindowValid(host))
    {
        return false;
    }
    WindowHandle candidate = kWindowInvalid;
    for (u32 i = g_z_order_count; i > 0u; --i)
    {
        const WindowHandle h = g_z_order[i - 1u];
        if (h == host || !WindowValid(h) || !g_windows[h].visible || !BspWindowVisibleOnCurrentWorkspace(h))
        {
            continue;
        }
        if (WindowTabsGroupLeader(static_cast<u32>(h)) == WindowTabsGroupLeader(static_cast<u32>(host)) &&
            WindowTabsIsGrouped(static_cast<u32>(host)))
        {
            continue;
        }
        candidate = h;
        break;
    }
    if (candidate == kWindowInvalid)
    {
        return false;
    }
    const bool ok = WindowTabsAttachWithHostInfo(static_cast<u32>(host), g_windows[host].title,
                                                 ClassifyWindowAbiLocked(host), static_cast<u32>(candidate),
                                                 g_windows[candidate].title, ClassifyWindowAbiLocked(candidate));
    if (ok)
    {
        CopyWindowRectOnly(g_windows[candidate].chrome, g_windows[host].chrome);
        (void)WindowTabsActivateTab(static_cast<u32>(host));
        WindowRaise(host);
    }
    return ok;
}

bool DesktopWindowTabStripClick(WindowHandle h, u32 cx, u32 cy)
{
    if (!WindowValid(h) || !WindowTabsIsGrouped(static_cast<u32>(h)))
    {
        return false;
    }
    WindowTabItem items[kMaxTabsPerGroup]{};
    u32 count = 0u;
    if (!WindowTabsGetTabStrip(static_cast<u32>(h), items, kMaxTabsPerGroup, count) || count == 0u)
    {
        return false;
    }
    const WindowChrome& c = g_windows[h].chrome;
    const u32 eff_tbh = EffectiveTitleHeight(c);
    const AeroTitlebarButtonRects aero_btns = ComputeAeroTitlebarButtons(c.x, c.y, c.w, eff_tbh, false);
    const TitlebarButtonRects std_btns = EffectiveTitlebarButtons(c);
    const u32 ctrl_left = IsDuetAeroTheme(ThemeCurrentId()) ? aero_btns.controls_left_x
                                                            : (std_btns.present ? std_btns.min.x : (c.x + c.w));
    const TitlebarTabStripLayout strip = ComputeTitlebarTabStripLayout(c.x, c.y, c.w, eff_tbh, ctrl_left, items, count);
    const TitlebarTabHit hit = HitTestTitlebarTabStrip(strip, cx, cy);
    if (hit.kind == TitlebarTabHitKind::SelectTab)
    {
        const WindowHandle target = static_cast<WindowHandle>(hit.handle);
        if (WindowValid(target))
        {
            CopyWindowRectOnly(g_windows[target].chrome, g_windows[h].chrome);
            (void)WindowTabsActivateTab(hit.handle);
            WindowRaise(target);
            return true;
        }
    }
    else if (hit.kind == TitlebarTabHitKind::DetachTab)
    {
        const WindowHandle target = static_cast<WindowHandle>(hit.handle);
        if (WindowTabsDetach(hit.handle) && WindowValid(target))
        {
            const auto info = FramebufferGet();
            const u32 fb_w = info.width ? info.width : 1024u;
            const u32 fb_h = info.height ? info.height : 768u;
            WindowMoveTo(target, (c.x + 24u + c.w <= fb_w) ? (c.x + 24u) : c.x,
                         (c.y + 24u + c.h <= fb_h) ? (c.y + 24u) : c.y);
            WindowRaise(target);
            if (g_bsp_mgr.IsAutoBspEnabled())
            {
                DesktopApplyBspTiling();
            }
            return true;
        }
    }
    return false;
}

bool DesktopWindowTabMergeDragged(WindowHandle dragged, u32 cx, u32 cy)
{
    if (!WindowValid(dragged))
    {
        return false;
    }
    const WindowChrome& dc = g_windows[dragged].chrome;
    for (u32 i = g_z_order_count; i > 0u; --i)
    {
        const WindowHandle target = g_z_order[i - 1u];
        if (target == dragged || !WindowValid(target) || !g_windows[target].visible ||
            !BspWindowVisibleOnCurrentWorkspace(target))
        {
            continue;
        }
        if (WindowTabsIsGrouped(static_cast<u32>(target)) && !WindowTabsIsActiveTab(static_cast<u32>(target)))
        {
            continue;
        }
        const WindowChrome& tc = g_windows[target].chrome;
        const u32 ttbh = EffectiveTitleHeight(tc);
        if (ShouldMergeDraggedTitlebars(dc.x, dc.y, dc.w, tc.x, tc.y, tc.w, ttbh, cx, cy))
        {
            const bool ok = WindowTabsAttachWithHostInfo(static_cast<u32>(target), g_windows[target].title,
                                                         ClassifyWindowAbiLocked(target), static_cast<u32>(dragged),
                                                         g_windows[dragged].title, ClassifyWindowAbiLocked(dragged));
            if (ok)
            {
                CopyWindowRectOnly(g_windows[dragged].chrome, tc);
                (void)WindowTabsActivateTab(static_cast<u32>(dragged));
                WindowRaise(dragged);
            }
            return ok;
        }
    }
    return false;
}

void DesktopSnapGridShowForWindow(WindowHandle h, u32 max_btn_x, u32 max_btn_y, u32 max_btn_w, u32 max_btn_h)
{
    if (!WindowValid(h))
    {
        return;
    }
    g_snap_popover.open = true;
    g_snap_popover.window = h;
    g_snap_popover.btn_x = max_btn_x;
    g_snap_popover.btn_y = max_btn_y;
    g_snap_popover.btn_w = max_btn_w;
    g_snap_popover.btn_h = max_btn_h;
    g_snap_popover.hover_cell = SnapGridCell::None;
}

void DesktopSnapGridHide()
{
    g_snap_popover = {};
}

bool DesktopSnapGridIsOpen()
{
    return g_snap_popover.open && WindowValid(g_snap_popover.window);
}

WindowHandle DesktopSnapGridWindow()
{
    return DesktopSnapGridIsOpen() ? g_snap_popover.window : kWindowInvalid;
}

void DesktopSnapGridUpdateHover(u32 cx, u32 cy)
{
    if (!DesktopSnapGridIsOpen())
    {
        return;
    }
    const auto info = FramebufferGet();
    const u32 fb_w = info.width ? info.width : 1024u;
    const u32 fb_h = info.height ? info.height : 768u;
    const SnapRect pop = ComputeSnapGridPopoverRect(g_snap_popover.btn_x, g_snap_popover.btn_y, g_snap_popover.btn_w,
                                                    g_snap_popover.btn_h, fb_w, fb_h);
    const SnapGridPopoverLayout lay = ComputeSnapGridCellRects(pop);
    g_snap_popover.hover_cell = HitTestSnapGridPopover(lay, cx, cy);
}

bool DesktopSnapGridContains(u32 cx, u32 cy)
{
    if (!DesktopSnapGridIsOpen())
    {
        return false;
    }
    const auto info = FramebufferGet();
    const SnapRect pop = ComputeSnapGridPopoverRect(g_snap_popover.btn_x, g_snap_popover.btn_y, g_snap_popover.btn_w,
                                                    g_snap_popover.btn_h, info.width ? info.width : 1024u,
                                                    info.height ? info.height : 768u);
    return cx >= pop.x && cx < pop.x + pop.w && cy >= pop.y && cy < pop.y + pop.h;
}

bool DesktopSnapGridHandleClick(u32 cx, u32 cy)
{
    if (!DesktopSnapGridIsOpen())
    {
        return false;
    }
    const auto info = FramebufferGet();
    const u32 fb_w = info.width ? info.width : 1024u;
    const u32 fb_h = info.height ? info.height : 768u;
    const SnapRect pop = ComputeSnapGridPopoverRect(g_snap_popover.btn_x, g_snap_popover.btn_y, g_snap_popover.btn_w,
                                                    g_snap_popover.btn_h, fb_w, fb_h);
    const SnapGridPopoverLayout lay = ComputeSnapGridCellRects(pop);
    const SnapGridCell cell = HitTestSnapGridPopover(lay, cx, cy);
    const WindowHandle target = g_snap_popover.window;
    g_snap_popover = {};
    if (cell == SnapGridCell::None || !WindowValid(target))
    {
        return false;
    }
    DesktopApplySnapGridCell(target, static_cast<u8>(cell));
    return true;
}

void DesktopApplySnapGridCell(WindowHandle h, u8 cell_raw)
{
    if (!WindowValid(h))
    {
        return;
    }
    const SnapGridCell cell = static_cast<SnapGridCell>(cell_raw);
    if (cell == SnapGridCell::None)
    {
        return;
    }
    if (cell == SnapGridCell::MaximizeFull)
    {
        WindowMaximize(h);
        WindowRaise(h);
        return;
    }
    const SnapRect target = ComputeSnapGridTargetRect(cell, CurrentWorkAreaRect());
    if (target.w > 0u && target.h > 0u)
    {
        WindowSnapToRect(h, target);
        WindowRaise(h);
    }
}

} // namespace duetos::drivers::video
