#include "apps/settings.h"

#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

namespace duetos::apps::settings
{

// Cached typematic indices so the panel can render the
// current values + so successive +/- key presses step from a
// known anchor. Defaults match the BIOS-set typematic the
// PS/2 controller comes up with on most hardware. Lifted out
// of the anonymous namespace so KeyboardTypematic{Rate,Delay}Idx
// + KeyboardSetTypematicIdx can read/write them — those are the
// hooks SessionRestoreApply / SessionRestoreSave use to round-
// trip these values through SESSION.CFG.
constinit u8 g_rate_idx = 0xB; // ~10.9 Hz — comfortable
constinit u8 g_delay_idx = 1;  // 500 ms

namespace
{

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// ---------------------------------------------------------------
// Pass D chrome: KEYBOARD panel. Header (Title Bold) + footer
// (Caption hint band) AppLabels. All the live-data rows (IRQ
// counts, typematic indices, modifier flags, layout name) stay
// raw paint because they recompose every paint via Ps2KeyboardStats
// / WindowModifierState / Ps2KeyboardLayout.

constinit char g_kbd_header[16] = "KEYBOARD";
constinit char g_kbd_footer[64] = "F/S:rate Q/D:delay  1-6:layout";

constinit auto g_settings_keyboard = MakeWidgetGroup(AppLabel{}, AppLabel{});

constinit bool g_settings_keyboard_bound = false;
constinit bool g_settings_keyboard_self_test_passed = false;

AppLabel& KbdHeader()
{
    return g_settings_keyboard.chain.head;
}
AppLabel& KbdFooter()
{
    return g_settings_keyboard.chain.tail.head;
}

constexpr u32 kKbdHeaderH = 14U;
constexpr u32 kKbdFooterH = 12U;
constexpr u32 kKbdTotalH = 188U;

AppThemeSurface KeyboardSurface()
{
    const auto& th = ThemeCurrent();
    const u32 raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
    return ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer,
                                  th.taskbar_bg, th.glass_alpha, th.aurora_wallpaper);
}

void KeyboardBodyBounds(u32 y, u32 h, u32* body_y0, u32* body_y1, u32* view_h)
{
    *body_y0 = y + kKbdHeaderH + 2U;
    *body_y1 = (h > kKbdFooterH + 2U) ? (y + h - kKbdFooterH - 2U) : y;
    *view_h = (*body_y1 > *body_y0) ? (*body_y1 - *body_y0) : 0U;
}

void BindSettingsKeyboardOnce()
{
    const AppThemeSurface surf = KeyboardSurface();

    AppLabel& h = KbdHeader();
    h.text = g_kbd_header;
    h.role = ChromeTextRole::Title;
    h.weight = ChromeTextWeight::Bold;
    h.fg_rgb = surf.fg;
    h.bg_rgb = surf.bg;
    h.align_left = true;

    AppLabel& f = KbdFooter();
    f.text = g_kbd_footer;
    f.role = ChromeTextRole::Caption;
    f.weight = ChromeTextWeight::Regular;
    f.fg_rgb = surf.footer_fg;
    f.bg_rgb = surf.bg;
    f.align_left = true;
    g_settings_keyboard_bound = true;
}

void RebindSettingsKeyboardBounds(u32 x, u32 y, u32 w, u32 h)
{
    KbdHeader().bounds = Rect{x, y, w, kKbdHeaderH};
    const u32 fy = (h > kKbdFooterH) ? y + h - kKbdFooterH : y;
    KbdFooter().bounds = Rect{x, fy, w, kKbdFooterH};
}

void AppendDec(char* out, u32 cap, u32* o, u64 v)
{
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
    while (n > 0 && *o + 1 < cap)
        out[(*o)++] = tmp[--n];
}

void AppendStr(char* out, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1 < cap)
        out[(*o)++] = *s++;
}

void Draw(u32 x, u32 y, u32 w, u32 h)
{
    using duetos::drivers::video::ChromeTextDraw;
    const AppThemeSurface surf = KeyboardSurface();
    const u32 bg = surf.bg;
    const u32 fg = surf.fg;
    const u32 dim = surf.fg_muted;
    if (w < 8 * 24 || h < 8 * 8)
        return;

    BindSettingsKeyboardOnce();
    RebindSettingsKeyboardBounds(x, y, w, h);
    Compose ctx{};
    g_settings_keyboard.PaintAll(ctx);

    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    KeyboardBodyBounds(y, h, &body_y0, &body_y1, &view_h);
    if (view_h == 0U)
        return;

    const u32 max_scroll = (kKbdTotalH > view_h) ? (kKbdTotalH - view_h) : 0U;
    u32 scroll_y = SettingsPanelScrollY(Panel::Keyboard);
    if (scroll_y > max_scroll)
    {
        scroll_y = max_scroll;
        SettingsSetPanelScrollY(Panel::Keyboard, scroll_y);
    }

    auto draw_scrolled_line = [&](u32 vy, ChromeTextRole role, const char* txt, u32 lfg)
    {
        const i64 sy = static_cast<i64>(body_y0) + static_cast<i64>(vy) - static_cast<i64>(scroll_y);
        if (sy >= static_cast<i64>(body_y0) && sy + 12 <= static_cast<i64>(body_y1))
            ChromeTextDraw(role, x, static_cast<u32>(sy), txt, lfg, bg);
    };

    draw_scrolled_line(0U, ChromeTextRole::Body, "CONTROLLER: 8042 PS/2 (IRQ 1)", dim);
    draw_scrolled_line(12U, ChromeTextRole::Body, "REPEAT: programmable typematic", dim);

    const auto stats = duetos::drivers::input::Ps2KeyboardStats();
    char line[80];
    u32 o = 0;
    AppendStr(line, sizeof(line), &o, "IRQS: ");
    AppendDec(line, sizeof(line), &o, stats.irqs_seen);
    line[o] = '\0';
    draw_scrolled_line(30U, ChromeTextRole::Body, line, fg);
    o = 0;
    AppendStr(line, sizeof(line), &o, "BYTES BUFFERED: ");
    AppendDec(line, sizeof(line), &o, stats.bytes_buffered);
    line[o] = '\0';
    draw_scrolled_line(42U, ChromeTextRole::Body, line, dim);
    o = 0;
    AppendStr(line, sizeof(line), &o, "BYTES DROPPED: ");
    AppendDec(line, sizeof(line), &o, stats.bytes_dropped);
    line[o] = '\0';
    draw_scrolled_line(54U, ChromeTextRole::Body, line, dim);

    const u8 mods = duetos::drivers::video::WindowModifierState();
    o = 0;
    AppendStr(line, sizeof(line), &o, "MODIFIERS:");
    if ((mods & duetos::drivers::input::kKeyModShift) != 0)
        AppendStr(line, sizeof(line), &o, " SHIFT");
    if ((mods & duetos::drivers::input::kKeyModCtrl) != 0)
        AppendStr(line, sizeof(line), &o, " CTRL");
    if ((mods & duetos::drivers::input::kKeyModAlt) != 0)
        AppendStr(line, sizeof(line), &o, " ALT");
    if ((mods & duetos::drivers::input::kKeyModCapsLock) != 0)
        AppendStr(line, sizeof(line), &o, " CAPS");
    if (mods == 0)
        AppendStr(line, sizeof(line), &o, " (none)");
    line[o] = '\0';
    draw_scrolled_line(72U, ChromeTextRole::Body, line, fg);

    o = 0;
    AppendStr(line, sizeof(line), &o, "REPEAT RATE IDX: ");
    AppendDec(line, sizeof(line), &o, g_rate_idx);
    AppendStr(line, sizeof(line), &o, " (lower = faster, 0..31)");
    line[o] = '\0';
    draw_scrolled_line(88U, ChromeTextRole::Body, line, fg);

    o = 0;
    AppendStr(line, sizeof(line), &o, "REPEAT DELAY IDX: ");
    AppendDec(line, sizeof(line), &o, g_delay_idx);
    static const char* kDelayMs[4] = {"250 ms", "500 ms", "750 ms", "1000 ms"};
    AppendStr(line, sizeof(line), &o, " (");
    AppendStr(line, sizeof(line), &o, kDelayMs[g_delay_idx & 0x3]);
    AppendStr(line, sizeof(line), &o, ")");
    line[o] = '\0';
    draw_scrolled_line(100U, ChromeTextRole::Body, line, fg);

    draw_scrolled_line(116U, ChromeTextRole::Caption, "F : faster repeat   S : slower repeat", dim);
    draw_scrolled_line(128U, ChromeTextRole::Caption, "D : longer delay    Q : shorter delay", dim);

    o = 0;
    AppendStr(line, sizeof(line), &o, "ACTIVE LAYOUT: ");
    switch (duetos::drivers::input::Ps2KeyboardLayout())
    {
    case duetos::drivers::input::KeyboardLayout::US:
        AppendStr(line, sizeof(line), &o, "US QWERTY");
        break;
    case duetos::drivers::input::KeyboardLayout::UK:
        AppendStr(line, sizeof(line), &o, "UK QWERTY");
        break;
    case duetos::drivers::input::KeyboardLayout::Dvorak:
        AppendStr(line, sizeof(line), &o, "DVORAK SIMPLIFIED");
        break;
    case duetos::drivers::input::KeyboardLayout::DE:
        AppendStr(line, sizeof(line), &o, "DE QWERTZ (ASCII subset)");
        break;
    case duetos::drivers::input::KeyboardLayout::FR:
        AppendStr(line, sizeof(line), &o, "FR AZERTY (ASCII subset)");
        break;
    case duetos::drivers::input::KeyboardLayout::Colemak:
        AppendStr(line, sizeof(line), &o, "COLEMAK");
        break;
    case duetos::drivers::input::KeyboardLayout::ES:
        AppendStr(line, sizeof(line), &o, "ES QWERTY (ASCII subset)");
        break;
    }
    line[o] = '\0';
    draw_scrolled_line(146U, ChromeTextRole::Body, line, surf.header_fg);
    draw_scrolled_line(158U, ChromeTextRole::Caption, "1:US  2:UK  3:DVORAK  4:DE  5:FR  6:COLEMAK  7:ES", dim);
    draw_scrolled_line(170U, ChromeTextRole::Caption, "(DE/FR/ES: right Alt is AltGr; no accented letters yet)", dim);

    if (kKbdTotalH > view_h && view_h > 8U && w >= 8U)
    {
        const u32 sb_x = x + w - 3U;
        duetos::drivers::video::FramebufferFillRect(sb_x, body_y0, 3U, view_h, surf.surface_recess);
        u32 thumb_h = (view_h * view_h) / kKbdTotalH;
        if (thumb_h < 12U)
            thumb_h = 12U;
        if (thumb_h > view_h)
            thumb_h = view_h;
        const u32 thumb_y = body_y0 + ((max_scroll > 0U) ? ((view_h - thumb_h) * scroll_y) / max_scroll : 0U);
        duetos::drivers::video::FramebufferFillRect(sb_x, thumb_y, 3U, thumb_h, surf.fg_dim);
    }
}

void Metrics(u32 /*w*/, u32 h, u32* out_total_h, u32* out_view_h)
{
    u32 body_y0 = 0, body_y1 = 0;
    KeyboardBodyBounds(0U, h, &body_y0, &body_y1, out_view_h);
    *out_total_h = kKbdTotalH;
}

bool Key(char c)
{
    auto apply = []()
    {
        if (duetos::drivers::input::Ps2KeyboardSetTypematic(g_rate_idx, g_delay_idx))
        {
            duetos::drivers::video::NotifyShow("typematic updated");
        }
        else
        {
            duetos::drivers::video::NotifyShow("typematic write rejected");
        }
    };
    if (c == 'f' || c == 'F')
    {
        if (g_rate_idx > 0)
            --g_rate_idx;
        apply();
        return true;
    }
    if (c == 's' || c == 'S')
    {
        if (g_rate_idx < 31)
            ++g_rate_idx;
        apply();
        return true;
    }
    if (c == 'd' || c == 'D')
    {
        if (g_delay_idx < 3)
            ++g_delay_idx;
        apply();
        return true;
    }
    if (c == 'q' || c == 'Q')
    {
        if (g_delay_idx > 0)
            --g_delay_idx;
        apply();
        return true;
    }
    using duetos::drivers::input::KeyboardLayout;
    using duetos::drivers::input::Ps2KeyboardSetLayout;
    if (c == '1')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::US);
        duetos::drivers::video::NotifyShow("layout: US QWERTY");
        return true;
    }
    if (c == '2')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::UK);
        duetos::drivers::video::NotifyShow("layout: UK QWERTY");
        return true;
    }
    if (c == '3')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::Dvorak);
        duetos::drivers::video::NotifyShow("layout: Dvorak");
        return true;
    }
    if (c == '4')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::DE);
        duetos::drivers::video::NotifyShow("layout: DE QWERTZ");
        return true;
    }
    if (c == '5')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::FR);
        duetos::drivers::video::NotifyShow("layout: FR AZERTY");
        return true;
    }
    if (c == '6')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::Colemak);
        duetos::drivers::video::NotifyShow("layout: Colemak");
        return true;
    }
    if (c == '7')
    {
        Ps2KeyboardSetLayout(KeyboardLayout::ES);
        duetos::drivers::video::NotifyShow("layout: ES QWERTY");
        return true;
    }
    return false;
}

} // namespace

void SettingsKeyboardInit()
{
    SettingsRegisterPanel(Panel::Keyboard, Draw, Key);
    SettingsRegisterPanelInput(Panel::Keyboard, nullptr, Metrics);
}

void SettingsKeyboardSelfTest()
{
    using duetos::arch::SerialWrite;
    bool ok = true;

    // Pass D chrome: bind + rebind only. Skipping PaintAll because
    // under TTF themes (duet*) AppLabel::PaintSelf routes into
    // TtfDrawString -> CompositeCoverage -> FramebufferBlendFill at
    // the synthetic (0,0) origin and races the compositor lock
    // before the WM is online (silent boot halt). The live Draw()
    // path exercises paint when the settings shell composes us.
    BindSettingsKeyboardOnce();
    RebindSettingsKeyboardBounds(0U, 0U, 256U, 200U);

    if (g_kbd_header[0] == '\0' || g_kbd_footer[0] == '\0')
        ok = false;
    if (KbdHeader().text == nullptr || KbdFooter().text == nullptr)
        ok = false;

    g_settings_keyboard_self_test_passed = ok;
    SerialWrite(ok ? "[settings-keyboard-selftest] PASS\n" : "[settings-keyboard-selftest] FAIL\n");
}

bool SettingsKeyboardSelfTestPassed()
{
    return g_settings_keyboard_self_test_passed;
}

u8 KeyboardTypematicRateIdx()
{
    return g_rate_idx;
}

u8 KeyboardTypematicDelayIdx()
{
    return g_delay_idx;
}

void KeyboardSetTypematicIdx(u8 rate, u8 delay)
{
    if (rate > 31)
        rate = 31;
    if (delay > 3)
        delay = 3;
    g_rate_idx = rate;
    g_delay_idx = delay;
    duetos::drivers::input::Ps2KeyboardSetTypematic(g_rate_idx, g_delay_idx);
}

} // namespace duetos::apps::settings
