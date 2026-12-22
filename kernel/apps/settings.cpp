#include "apps/settings.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "drivers/gpu/dpms.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "core/session_restore.h"
#include "power/reboot.h"
#include "security/auth.h"
#include "security/login.h"
#include "time/timezone.h"

namespace duetos::apps::settings
{

using duetos::drivers::video::ButtonWidget;
using duetos::drivers::video::ChromeTextDraw;
using duetos::drivers::video::ChromeTextMeasure;
using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeApplyToAll;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::ThemeCurrentId;
using duetos::drivers::video::ThemeCycle;
using duetos::drivers::video::ThemeId;
using duetos::drivers::video::ThemeIdName;
using duetos::drivers::video::ThemeSet;
using duetos::drivers::video::WindowActive;
using duetos::drivers::video::WindowGetOpacity;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowIsAlive;
using duetos::drivers::video::WindowSetOpacity;

namespace
{

// Per-button dispatch — index = id - kIdBase. The labels live in
// .rodata so we can hand the pointer straight to the widget layer
// (it expects caller-owned strings).
struct Action
{
    const char* label;
    void (*fn)();
};

// Active-window opacity step matches the Ctrl+Alt+, / Ctrl+Alt+.
// chord step. Lower bound 64 (anything below renders chrome
// unreadable); upper bound 255 (fully opaque).
constexpr u8 kOpacityStep = 32;
constexpr u8 kOpacityMin = 64;

// Sub-panel registry. Indexed by Panel enum value. Each slot
// is populated by SettingsRegisterPanel from the panel's own
// .cpp; the General panel is handled inline in DrawFn /
// SettingsFeedChar so it doesn't register here.
struct PanelSlot
{
    PanelDrawFn draw;
    PanelKeyFn key;
    PanelMouseFn mouse;
    PanelContentMetricsFn metrics;
};
constinit PanelSlot g_panels[static_cast<u32>(Panel::kCount)] = {};
constinit Panel g_active_panel = Panel::General;
constinit u32 g_panel_scroll_y[static_cast<u32>(Panel::kCount)] = {};

void DoThemePrev()
{
    // ThemeCycle only advances forward, so step kCount-1 times.
    const u32 n = static_cast<u32>(ThemeId::kCount);
    for (u32 i = 0; i + 1 < n; ++i)
    {
        ThemeCycle();
    }
    ThemeApplyToAll();
}

void DoThemeNext()
{
    ThemeCycle();
    ThemeApplyToAll();
}

void DoOpacityDown()
{
    const auto active = WindowActive();
    if (active == kWindowInvalid || !WindowIsAlive(active))
    {
        return;
    }
    const u8 cur = WindowGetOpacity(active);
    const u8 next = (cur > kOpacityMin + kOpacityStep) ? static_cast<u8>(cur - kOpacityStep) : kOpacityMin;
    WindowSetOpacity(active, next);
}

void DoOpacityUp()
{
    const auto active = WindowActive();
    if (active == kWindowInvalid || !WindowIsAlive(active))
    {
        return;
    }
    const u8 cur = WindowGetOpacity(active);
    const u8 next = (cur > 0xFFu - kOpacityStep) ? 0xFFu : static_cast<u8>(cur + kOpacityStep);
    WindowSetOpacity(active, next);
}

void DoHighContrast()
{
    ThemeSet(ThemeId::HighContrast);
    ThemeApplyToAll();
}

void DoDefault()
{
    ThemeSet(ThemeId::Classic);
    ThemeApplyToAll();
    const auto active = WindowActive();
    if (active != kWindowInvalid && WindowIsAlive(active))
    {
        WindowSetOpacity(active, 0xFFu);
    }
}

void DoLogOut()
{
    // Persist theme + window positions before the gate goes up
    // so the next login lands in the same layout the user left.
    duetos::core::SessionRestoreSave();
    // A desktop logout ends only a session opened at the local console, and
    // only the one it checked (LoginDesktopLogout); a COM1 / drsh session
    // stays and the refusal is shown. The gate goes up in GUI mode: the
    // stored mode can be a stale Tty, and only the GUI gate holds back
    // desktop mouse input.
    const char* refusal =
        duetos::core::DesktopLogoutRefusalText(duetos::core::LoginDesktopLogout(duetos::core::LoginMode::Gui));
    if (refusal != nullptr)
        duetos::drivers::video::NotifyShowKind(refusal, duetos::drivers::video::NotifyKind::Warning);
}

void DoTzDown()
{
    duetos::time::TimezoneStep(false);
}

void DoTzUp()
{
    duetos::time::TimezoneStep(true);
}

[[noreturn]] void DoShutdown()
{
    // Persist theme + window positions before the firmware-level
    // shutdown — same discipline as DoLogOut. If S5 honours the
    // request the buffer hits FAT before the chip cuts power; if
    // not, we fall through to Halt and the caller's last known
    // session is still on disk.
    duetos::core::SessionRestoreSave();
    duetos::drivers::video::NotifyShow("shutting down...");
    duetos::arch::SerialWrite("[settings] user invoked shutdown\n");
    // Move the DPMS state machine to Off so any registered driver
    // hook (e.g. eDP power-down on real GPUs, once one is wired)
    // gets the chance to drop power before ACPI shutdown. On v0
    // there is no driver hook so this is bookkeeper-only — the
    // recorded state still matches the user's request, which makes
    // the inspect-shell history coherent.
    duetos::drivers::gpu::DpmsSetState(duetos::drivers::gpu::DpmsState::Off);
    // KernelHalt flushes storage first (power/shutdown.h), then S5.
    duetos::core::KernelHalt();
}

[[noreturn]] void DoReboot()
{
    duetos::core::SessionRestoreSave();
    duetos::drivers::video::NotifyShow("rebooting...");
    duetos::arch::SerialWrite("[settings] user invoked reboot\n");
    // Reboot transitions through Standby → Off so a future driver
    // hook can implement a graceful blank then full power-down. The
    // bookkeeper-only path is identical to DoShutdown for now.
    duetos::drivers::gpu::DpmsSetState(duetos::drivers::gpu::DpmsState::Standby);
    duetos::drivers::gpu::DpmsSetState(duetos::drivers::gpu::DpmsState::Off);
    duetos::core::KernelReboot();
}

// Power actions follow the shell's rule for `reboot` / `shutdown`
// (RequirePowerRight): whoever is signed in at the machine may end it. A
// COM1 / drsh session does not give the person at the desktop power rights.
// The refusal is an expected outcome, shown to the user.
bool PowerActionAllowed()
{
    if (duetos::core::AuthLocalConsoleMayPower())
    {
        return true;
    }
    duetos::arch::SerialWrite("[settings] power action refused: not signed in at this computer\n");
    duetos::drivers::video::NotifyShowKind("Only someone signed in at this computer can restart it or shut it down.",
                                           duetos::drivers::video::NotifyKind::Warning);
    return false;
}

// Settings actions are nullary; the [[noreturn]] shutdown / reboot
// helpers don't fit that signature. Wrap them in tiny shims so the
// dispatch table can hold a uniform `void()` pointer. A refused shim
// returns; an allowed one never comes back.
void DoShutdownShim()
{
    if (!PowerActionAllowed())
    {
        return;
    }
    DoShutdown();
}

void DoRebootShim()
{
    if (!PowerActionAllowed())
    {
        return;
    }
    DoReboot();
}

constexpr Action kActions[kIdCount] = {
    {"THEME PREV", DoThemePrev},
    {"THEME NEXT", DoThemeNext},
    {"OPACITY -", DoOpacityDown},
    {"OPACITY +", DoOpacityUp},
    {"HIGH CTRST", DoHighContrast},
    {"DEFAULT", DoDefault},
    {"LOG OUT", DoLogOut},
    {"TZ -", DoTzDown},
    {"TZ +", DoTzUp},
    {"REBOOT", DoRebootShim},
    {"SHUTDOWN", DoShutdownShim},
};

struct State
{
    WindowHandle handle;
};

constinit State g_state = {kWindowInvalid};

// Layout constants.
constexpr u32 kBtnX = 8;
constexpr u32 kBtnY = 8;
constexpr u32 kBtnW = 92;
constexpr u32 kBtnH = 22;
constexpr u32 kBtnGap = 4;
constexpr u32 kReadoutX = 112; // right of the button column

// ---- Pass D chrome: AppToolbar tab strip + 6 sub-panel buttons
// (GEN/DSP/SND/KBD/MSE/DT) + AppLabel status footer at the top of
// the readout column (cx + kReadoutX onward). The 11 left-column
// action buttons (THEME PREV/NEXT, OPACITY -/+, etc.) stay on the
// legacy WidgetRegisterButton path — their kIdBase..kIdBase+11 ID
// range is load-bearing for the boot-time DispatchById hit-test.
// The readout content (theme/opacity/wall clock/users) stays raw
// paint — heterogeneous Body-role rows with measured value
// columns AppLabel can't compose without losing alignment. The
// Pass D win here is making the panel-switcher discoverable
// (click instead of memorising 1..5 number-key shortcuts).

constexpr u32 kTabStripH = 22U;
constexpr u32 kTabBtnW = 38U;
constexpr u32 kTabBtnGap = 4U;
constexpr u32 kTabPadX = 4U;
constexpr u32 kFooterBandH = 12U;
constexpr u32 kFooterPadX = 4U;

// Six tab buttons — one per Panel enum value. Order matches the
// '0'..'5' panel-switcher number keys so on-screen order aligns
// with the keyboard shortcuts.
constexpr u32 kTabBtnCount = static_cast<u32>(Panel::kCount);
static_assert(kTabBtnCount == 6, "Update kTabLabels / kTabClicks if Panel::kCount changes");

// AppLabel stores text by pointer so the buffer must outlive
// every Paint. Composed by RefreshSettingsFooter() before
// PaintAll fires.
constinit char g_footer_text[96] = {};

// Pass D umbrella result + mouse-state edge detector for
// SettingsMouseInput. The legacy DispatchById path stays the
// source of truth for the 11 left-column action buttons; this
// edge detector only drives the new tab-strip widget chain.
constinit bool g_self_test_passed = false;
constinit bool g_prev_left_down = false;
// The current left-button gesture began on a point Settings owned.
constinit bool g_press_owned = false;
// The last packet reached the controls with a real point, so the next
// foreign packet must be delivered once (as "nowhere") to clear hover.
constinit bool g_pointer_was_valid = false;

// Forward-declared click trampolines — AppButton::on_click is a
// plain `void (*)()` so the constinit g_settings below captures
// them by function-pointer value.
void ClickTabGeneral();
void ClickTabDisplay();
void ClickTabSound();
void ClickTabKeyboard();
void ClickTabMouse();
void ClickTabDateTime();

using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// Toolbar (back), then 6 tab AppButtons in panel order, then
// footer AppLabel (overlays the bottom hint band). Reverse
// declaration order is dispatch order — tab buttons get first
// refusal on clicks.
constinit auto g_settings = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                                            AppButton{}, AppButton{}, AppLabel{});

constinit bool g_settings_bound = false;

// Walk the recursive WidgetChain by hand to grab a stable pointer
// to each tab button. Chain order matches the MakeWidgetGroup
// argument list (toolbar -> 6 buttons -> label).
AppButton* TabButton(u32 i)
{
    auto& a = g_settings.chain.tail; // toolbar -> btn[0]
    auto& b = a.tail;                // btn[0] -> btn[1]
    auto& c2 = b.tail;               // btn[1] -> btn[2]
    auto& d = c2.tail;               // btn[2] -> btn[3]
    auto& e = d.tail;                // btn[3] -> btn[4]
    auto& f = e.tail;                // btn[4] -> btn[5]
    AppButton* btns[kTabBtnCount] = {&a.head, &b.head, &c2.head, &d.head, &e.head, &f.head};
    return btns[i];
}

AppThemeSurface SettingsSurface()
{
    const auto& th = ThemeCurrent();
    const u32 raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
    return ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer,
                                  th.taskbar_bg, th.glass_alpha, th.aurora_wallpaper);
}

void ApplySettingsPalette()
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;

    const auto& th = ThemeCurrent();
    const AppThemeSurface surf = SettingsSurface();

    auto& toolbar = g_settings.chain.head;
    toolbar.bg_rgb = surf.toolbar_bg;

    for (u32 i = 0; i < kTabBtnCount; ++i)
    {
        AppButton* btn = TabButton(i);
        const bool active = (static_cast<u32>(g_active_panel) == i);
        const bool hovered = HasFlag(btn->state.flags, WidgetStateFlags::Hover);
        if (surf.aurora)
        {
            u32 bg = active ? surf.sel_bg : surf.surface_recess;
            if (hovered && !active)
                bg = BlendOver(bg, surf.header_fg, 36U);
            btn->bg_rgb = bg;
            btn->fg_rgb = active ? surf.sel_fg : (hovered ? surf.fg : surf.fg_muted);
        }
        else
        {
            btn->bg_rgb = active ? th.taskbar_accent : 0U;
            btn->fg_rgb = active ? PickContrastingInk(th.taskbar_accent, surf.fg) : 0x00101828U;
        }
        btn->weight = active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
    }

    auto& label = g_settings.chain.tail.tail.tail.tail.tail.tail.tail.head;
    label.fg_rgb = surf.footer_fg;
    label.bg_rgb = surf.footer_bg;
}

void BindSettingsOnce()
{
    if (g_settings_bound)
        return;
    g_settings_bound = true;

    static const char* const kTabLabels[kTabBtnCount] = {"GEN", "DSP", "SND", "KBD", "MSE", "DT"};
    using ClickFn = void (*)();
    static constexpr ClickFn kTabClicks[kTabBtnCount] = {ClickTabGeneral,  ClickTabDisplay, ClickTabSound,
                                                         ClickTabKeyboard, ClickTabMouse,   ClickTabDateTime};
    for (u32 i = 0; i < kTabBtnCount; ++i)
    {
        AppButton* btn = TabButton(i);
        btn->label = kTabLabels[i];
        btn->on_click = kTabClicks[i];
        btn->weight = ChromeTextWeight::Regular;
    }

    auto& label = g_settings.chain.tail.tail.tail.tail.tail.tail.tail.head;
    label.text = g_footer_text;
    label.role = ChromeTextRole::Caption;
    label.weight = ChromeTextWeight::Regular;
    label.align_left = true;
    ApplySettingsPalette();
}

void ComputeSubPanelRect(u32 cx, u32 cy, u32 cw, u32 ch, u32* sx, u32* sy, u32* sw, u32* sh)
{
    *sx = cx + kReadoutX;
    *sy = cy + kTabStripH + 2U;
    *sw = (cw > kReadoutX + 4U) ? (cw - kReadoutX - 4U) : 0U;
    const u32 reserve = kTabStripH + 2U + kFooterBandH + 4U;
    *sh = (ch > reserve) ? (ch - reserve) : 0U;
}

constexpr u32 kGeneralContentTotalH = 148U;

void ComputeGeneralBodyMetrics(u32 sh, u32* out_total_h, u32* out_view_h)
{
    *out_total_h = kGeneralContentTotalH;
    *out_view_h = (sh > 20U) ? (sh - 20U) : 0U;
}

// Re-anchor the toolbar + tab buttons + footer label to the live
// window's client rect. Called from DrawFn before PaintAll and
// from SettingsMouseInput before DispatchEvent so hit-tests +
// visuals stay consistent across window moves / resizes. The tab
// strip lives at the top of the readout area (cx + kReadoutX) so
// the 11 left-column action buttons are unaffected; the footer
// spans the full client width as a status hint.
void RebindSettingsBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const u32 strip_x = (cw > kReadoutX) ? cx + kReadoutX : cx;
    const u32 strip_w = (cw > kReadoutX) ? cw - kReadoutX : 0;
    auto& toolbar = g_settings.chain.head;
    toolbar.bounds = Rect{strip_x, cy, strip_w, kTabStripH};

    // Fit all 6 tabs inside strip_w without clipping the rightmost tab ("DT").
    const u32 total_gaps = (kTabBtnCount > 1U) ? ((kTabBtnCount - 1U) * kTabBtnGap) : 0U;
    const u32 avail_w = (strip_w > 2U * kTabPadX + total_gaps) ? (strip_w - 2U * kTabPadX - total_gaps) : 0U;
    const u32 fitted_w = (kTabBtnCount > 0U && avail_w > 0U) ? (avail_w / kTabBtnCount) : kTabBtnW;
    const u32 tab_w =
        (fitted_w < kTabBtnW) ? ((fitted_w >= 26U) ? fitted_w : 26U) : ((fitted_w <= 48U) ? fitted_w : 48U);
    const u32 tab_y = cy + 2U;
    const u32 tab_h = (kTabStripH > 4U) ? (kTabStripH - 4U) : kTabStripH;
    for (u32 i = 0; i < kTabBtnCount; ++i)
    {
        const u32 bx = strip_x + kTabPadX + i * (tab_w + kTabBtnGap);
        TabButton(i)->bounds = Rect{bx, tab_y, tab_w, tab_h};
        // Bold the active tab so the visual selection state is
        // unambiguous (legacy UX had no distinction at all).
        TabButton(i)->weight =
            (static_cast<u32>(g_active_panel) == i) ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
    }

    auto& label = g_settings.chain.tail.tail.tail.tail.tail.tail.tail.head;
    const u32 fy = (ch > kFooterBandH) ? cy + ch - kFooterBandH : cy;
    const u32 fw = (cw > 2U * kFooterPadX) ? cw - 2U * kFooterPadX : cw;
    label.bounds = Rect{cx + kFooterPadX, fy, fw, kFooterBandH};
}

// Append `s` (NUL-terminated) onto `dst` at offset `*o`, capped at
// `cap - 1` bytes. Mirrors the Files / Taskman footer helpers.
void FooterAppend(char* dst, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1 < cap)
    {
        dst[(*o)++] = *s++;
    }
}

// Re-compose g_footer_text from the active panel. Called from
// DrawFn before PaintAll so the AppLabel sees the current frame's
// text. Replaces the legacy raw-paint hint at the top of the
// readout area.
void RefreshSettingsFooter()
{
    u32 o = 0;
    g_footer_text[0] = '\0';
    // The digit map holds wherever the active panel does not bind the
    // digit itself (its own hint line says which it binds); Tab always
    // steps to the next panel.
    FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "TAB:next  0-5:panel  [");
    static const char* const kShortName[kTabBtnCount] = {"GEN", "DSP", "SND", "KBD", "MSE", "DT"};
    const u32 idx = static_cast<u32>(g_active_panel);
    FooterAppend(g_footer_text, sizeof(g_footer_text), &o, (idx < kTabBtnCount) ? kShortName[idx] : "?");
    FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "]");
    if (o < sizeof(g_footer_text))
        g_footer_text[o] = '\0';
    else
        g_footer_text[sizeof(g_footer_text) - 1] = '\0';
}

// Click trampolines — each one sets the active panel directly,
// matching the SettingsFeedChar '0'..'5' branch.
void ClickTabGeneral()
{
    g_active_panel = Panel::General;
}
void ClickTabDisplay()
{
    g_active_panel = Panel::Display;
}
void ClickTabSound()
{
    g_active_panel = Panel::Sound;
}
void ClickTabKeyboard()
{
    g_active_panel = Panel::Keyboard;
}
void ClickTabMouse()
{
    g_active_panel = Panel::Mouse;
}
void ClickTabDateTime()
{
    g_active_panel = Panel::DateTime;
}

// 0..9 -> '0'..'9'; >=10 wraps to '?'. Used by the wall-clock readout.
constexpr char Digit(u32 v)
{
    return (v < 10) ? static_cast<char>('0' + v) : '?';
}

// Format "HH:MM:SS YYYY-MM-DD" into a fixed 20-byte buffer (NUL).
void FormatRtc(const arch::RtcTime& t, char out[20])
{
    out[0] = Digit(t.hour / 10);
    out[1] = Digit(t.hour % 10);
    out[2] = ':';
    out[3] = Digit(t.minute / 10);
    out[4] = Digit(t.minute % 10);
    out[5] = ':';
    out[6] = Digit(t.second / 10);
    out[7] = Digit(t.second % 10);
    out[8] = ' ';
    const u16 yr = t.year;
    out[9] = Digit((yr / 1000) % 10);
    out[10] = Digit((yr / 100) % 10);
    out[11] = Digit((yr / 10) % 10);
    out[12] = Digit(yr % 10);
    out[13] = '-';
    out[14] = Digit(t.month / 10);
    out[15] = Digit(t.month % 10);
    out[16] = '-';
    out[17] = Digit(t.day / 10);
    out[18] = Digit(t.day % 10);
    out[19] = '\0';
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;

    if (cw < kReadoutX + 32 || ch < 80)
    {
        return; // window too small; readout pane has nothing to paint
    }
    const AppThemeSurface surf = SettingsSurface();
    const u32 ink_fg = surf.fg;
    const u32 ink_muted = surf.fg_muted;
    const u32 ink_bg = surf.bg;

    // Fill ONLY the right-hand readout/sub-panel column so the 11 legacy
    // left-column ButtonWidgets painted by DesktopCompose before content_fn
    // remain visible over the themed window client background.
    const u32 readout_bg_x = cx + kReadoutX - 4U;
    const u32 readout_bg_w = (cw > kReadoutX - 4U) ? (cw - (kReadoutX - 4U)) : 0U;
    if (readout_bg_w > 0U)
    {
        FramebufferFillRect(readout_bg_x, cy, readout_bg_w, ch, ink_bg);
    }
    const u32 footer_band_y = (ch > kFooterBandH + 2U) ? (cy + ch - kFooterBandH - 2U) : cy;
    FramebufferFillRect(cx, footer_band_y, cw, kFooterBandH + 2U, surf.footer_bg);
    FramebufferFillRect(cx, footer_band_y, cw, 1U, surf.surface_line);

    // Pass D chrome: refresh the footer text from the live panel,
    // re-anchor the tab strip + footer label to the current client
    // rect, refresh live theme colours, and paint the WidgetGroup.
    BindSettingsOnce();
    ApplySettingsPalette();
    RefreshSettingsFooter();
    RebindSettingsBounds(cx, cy, cw, ch);
    Compose ctx{};
    g_settings.PaintAll(ctx);

    if (surf.aurora)
    {
        for (u32 i = 0; i < kTabBtnCount; ++i)
        {
            AppButton* btn = TabButton(i);
            const bool active = (static_cast<u32>(g_active_panel) == i);
            const bool hovered = HasFlag(btn->state.flags, WidgetStateFlags::Hover);
            if (active || hovered)
            {
                const u32 ring = active ? surf.header_fg : surf.surface_line;
                FramebufferDrawRoundRect(btn->bounds.x, btn->bounds.y, btn->bounds.w, btn->bounds.h, 5U, ring);
            }
        }
    }

    // Sub-panel dispatch. When a non-General panel is active
    // and registered, render its content into the readout area.
    if (g_active_panel != Panel::General)
    {
        const PanelSlot& s = g_panels[static_cast<u32>(g_active_panel)];
        if (s.draw != nullptr)
        {
            u32 sx = 0, sy = 0, sw = 0, sh = 0;
            ComputeSubPanelRect(cx, cy, cw, ch, &sx, &sy, &sw, &sh);
            if (sw >= 24 && sh >= 24)
                s.draw(sx, sy, sw, sh);
            return;
        }
        ChromeTextDraw(ChromeTextRole::Caption, cx + kReadoutX, cy + kTabStripH + 12, "(panel not registered yet)",
                       surf.fg_muted, ink_bg);
        return;
    }

    // Section header — Title + Bold pinned above the scrollable body.
    const u32 hdr_y = cy + kTabStripH + 4;
    ChromeTextDraw(ChromeTextRole::Title, cx + kReadoutX, hdr_y, "SETTINGS", ink_fg, ink_bg, ChromeTextWeight::Bold);

    u32 sx = 0, sy = 0, sw = 0, sh = 0;
    ComputeSubPanelRect(cx, cy, cw, ch, &sx, &sy, &sw, &sh);
    const u32 body_y0 = hdr_y + 16U;
    const u32 body_y1 = sy + sh;
    u32 total_h = 0, view_h = 0;
    ComputeGeneralBodyMetrics((body_y1 > hdr_y - sy) ? (body_y1 - sy) : 0U, &total_h, &view_h);
    const u32 max_scroll = (total_h > view_h) ? (total_h - view_h) : 0U;
    if (g_panel_scroll_y[0] > max_scroll)
        g_panel_scroll_y[0] = max_scroll;
    const u32 scroll_y = g_panel_scroll_y[0];

    auto draw_scrolled_row = [&](u32 vy, u32 row_h, auto&& fn)
    {
        const i64 y0 = static_cast<i64>(body_y0) + static_cast<i64>(vy) - static_cast<i64>(scroll_y);
        const i64 y1 = y0 + static_cast<i64>(row_h);
        if (y0 >= static_cast<i64>(body_y0) && y1 <= static_cast<i64>(body_y1))
            fn(static_cast<u32>(y0));
    };

    // Theme readout
    draw_scrolled_row(0U, 12U,
                      [&](u32 y)
                      {
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, "THEME:", ink_muted, ink_bg);
                          const char* name = ThemeIdName(ThemeCurrentId());
                          const u32 theme_label_w = ChromeTextMeasure(ChromeTextRole::Body, "THEME: ");
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + theme_label_w, y,
                                         (name != nullptr) ? name : "?", surf.header_fg, ink_bg);
                      });

    // Opacity readout
    draw_scrolled_row(
        12U, 12U,
        [&](u32 y)
        {
            ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, "OPACITY:", ink_muted, ink_bg);
            const u32 opacity_label_w = ChromeTextMeasure(ChromeTextRole::Body, "OPACITY: ");
            const auto active = WindowActive();
            if (active != kWindowInvalid && WindowIsAlive(active))
            {
                const u8 op = WindowGetOpacity(active);
                char hex[5] = {'0', 'x', 0, 0, 0};
                constexpr char kHex[] = "0123456789ABCDEF";
                hex[2] = kHex[(op >> 4) & 0xF];
                hex[3] = kHex[op & 0xF];
                ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + opacity_label_w, y, hex, ink_fg, ink_bg);
            }
            else
            {
                ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + opacity_label_w, y, "(no win)", ink_fg, ink_bg);
            }
        });

    // Wall clock + TZ
    arch::RtcTime t{};
    arch::RtcRead(&t);
    const u32 utc_label_w = ChromeTextMeasure(ChromeTextRole::Body, "UTC:  ");
    const u32 local_label_w = ChromeTextMeasure(ChromeTextRole::Body, "LOCAL: ");
    const u32 clock_label_w = (local_label_w > utc_label_w) ? local_label_w : utc_label_w;
    draw_scrolled_row(28U, 12U,
                      [&](u32 y)
                      {
                          char utc_buf[20];
                          FormatRtc(t, utc_buf);
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, "UTC:  ", ink_muted, ink_bg);
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + clock_label_w, y, utc_buf, ink_fg,
                                         ink_bg);
                      });

    const i32 off_min = duetos::time::TimezoneOffsetMinutes();
    arch::RtcTime local = t;
    {
        i32 total_min = static_cast<i32>(local.hour) * 60 + static_cast<i32>(local.minute) + off_min;
        while (total_min < 0)
            total_min += 1440;
        while (total_min >= 1440)
            total_min -= 1440;
        local.hour = static_cast<u8>(total_min / 60);
        local.minute = static_cast<u8>(total_min % 60);
    }
    draw_scrolled_row(40U, 12U,
                      [&](u32 y)
                      {
                          char local_buf[20];
                          FormatRtc(local, local_buf);
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, "LOCAL:", ink_muted, ink_bg);
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + clock_label_w, y, local_buf, ink_fg,
                                         ink_bg);
                      });

    draw_scrolled_row(52U, 12U,
                      [&](u32 y)
                      {
                          char tz[12] = {'T', 'Z', ':', ' ', ' ', ' ', '+', '0', '0', ':', '0', 0};
                          i32 m = off_min;
                          if (m < 0)
                          {
                              tz[6] = '-';
                              m = -m;
                          }
                          const u32 hh = static_cast<u32>(m) / 60;
                          const u32 mm = static_cast<u32>(m) % 60;
                          tz[7] = Digit(hh / 10);
                          tz[8] = Digit(hh % 10);
                          tz[10] = Digit(mm / 10);
                          char buf[14];
                          for (u32 i = 0; i < 11; ++i)
                              buf[i] = tz[i];
                          buf[11] = Digit(mm % 10);
                          buf[12] = '\0';
                          ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, buf, ink_muted, ink_bg);
                      });

    draw_scrolled_row(68U, 12U, [&](u32 y)
                      { ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX, y, "USERS:", ink_muted, ink_bg); });
    const u32 count = duetos::core::AuthAccountCount();
    for (u32 i = 0; i < count && i < 4; ++i)
    {
        duetos::core::AccountView v{};
        if (!duetos::core::AuthAccountAt(i, &v) || v.username == nullptr)
            continue;
        draw_scrolled_row(80U + 12U * i, 12U,
                          [&](u32 y)
                          {
                              const char* role = "GUEST";
                              switch (v.role)
                              {
                              case duetos::core::AuthRole::Admin:
                                  role = "ADMIN";
                                  break;
                              case duetos::core::AuthRole::User:
                                  role = "USER ";
                                  break;
                              case duetos::core::AuthRole::Guest:
                                  role = "GUEST";
                                  break;
                              }
                              char line[40];
                              u32 li = 0;
                              const char* w = v.username;
                              while (*w != '\0' && li < 16)
                                  line[li++] = *w++;
                              while (li < 18)
                                  line[li++] = ' ';
                              for (u32 ri = 0; role[ri] != '\0' && li < sizeof(line) - 1; ++ri)
                                  line[li++] = role[ri];
                              line[li] = '\0';
                              ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + 8, y, line, ink_fg, ink_bg);
                          });
    }
    if (count == 0)
    {
        draw_scrolled_row(
            80U, 12U,
            [&](u32 y) { ChromeTextDraw(ChromeTextRole::Body, cx + kReadoutX + 8, y, "(none)", ink_muted, ink_bg); });
    }

    if (total_h > view_h && view_h > 8U && sw >= 8U)
    {
        const u32 sb_x = sx + sw - 3U;
        FramebufferFillRect(sb_x, body_y0, 3U, view_h, surf.surface_recess);
        u32 thumb_h = (view_h * view_h) / total_h;
        if (thumb_h < 12U)
            thumb_h = 12U;
        if (thumb_h > view_h)
            thumb_h = view_h;
        const u32 thumb_y = body_y0 + ((max_scroll > 0U) ? ((view_h - thumb_h) * scroll_y) / max_scroll : 0U);
        FramebufferFillRect(sb_x, thumb_y, 3U, thumb_h, surf.fg_dim);
    }
}

bool DispatchById(u32 id)
{
    if (id < kIdBase || id >= kIdBase + kIdCount)
    {
        return false;
    }
    const u32 idx = id - kIdBase;
    if (kActions[idx].fn != nullptr)
    {
        kActions[idx].fn();
    }
    return true;
}

bool DispatchByChar(char c)
{
    switch (c)
    {
    case 't':
    case 'T':
        DoThemeNext();
        return true;
    case 'h':
    case 'H':
        DoHighContrast();
        return true;
    case '-':
    case '_':
        DoOpacityDown();
        return true;
    case '+':
    case '=':
        DoOpacityUp();
        return true;
    case '0':
        DoDefault();
        return true;
    default:
        return false;
    }
}

} // namespace

void SettingsInit(WindowHandle handle)
{
    g_state.handle = handle;
    duetos::drivers::video::WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetRepaintPeriod(handle, 1000U);
    duetos::drivers::video::WindowSetWheelHandler(handle, SettingsOnWheel);

    // Eleven buttons stacked vertically along the left of the panel.
    const auto& th = ThemeCurrent();
    const u32 normal = th.taskbar_tab_inactive;
    const u32 pressed = th.taskbar_accent;
    const u32 border = th.window_border;
    const u32 label_ink = th.banner_fg;
    for (u32 i = 0; i < kIdCount; ++i)
    {
        ButtonWidget b{};
        b.id = kIdBase + i;
        b.owner = handle;
        b.x = kBtnX;
        b.y = kBtnY + i * (kBtnH + kBtnGap);
        b.w = kBtnW;
        b.h = kBtnH;
        b.colour_normal = normal;
        b.colour_pressed = pressed;
        b.colour_border = border;
        b.colour_label = label_ink;
        b.label = kActions[i].label;
        duetos::drivers::video::WidgetRegisterButton(b);
    }

    // Sub-panel installers — each settings_<panel>.cpp registers
    // its draw + key callbacks with the framework. A panel that
    // hasn't shipped yet is a missing-symbol link error rather
    // than a silent placeholder; that's the right tradeoff —
    // catching the missing wiring at link time.
    SettingsDisplayInit();
    SettingsSoundInit();
    SettingsKeyboardInit();
    SettingsMouseInit();
    SettingsDateTimeInit();
}

WindowHandle SettingsWindow()
{
    return g_state.handle;
}

bool SettingsOnWidgetEvent(u32 id)
{
    return DispatchById(id);
}

bool SettingsFeedChar(char c)
{
    // Tab steps to the next panel (wrapping) from every panel. It is
    // the panel switch no sub-panel can shadow: the digit keys below
    // belong to the active sub-panel first.
    if (c == '\t')
    {
        g_active_panel = static_cast<Panel>((static_cast<u32>(g_active_panel) + 1U) % static_cast<u32>(Panel::kCount));
        return true;
    }
    // A resolution on trial is kept with K from every panel: the trial does
    // not end when the panel changes, and its toast named the key. No panel
    // but Display binds K, and without a trial the key goes on as before.
    if ((c == 'k' || c == 'K') && SettingsDisplayKeepTrial())
        return true;
    // A sub-panel that binds a digit (Keyboard layouts '1'..'7', Mouse
    // cursor shapes '1'..'9' and '0' reset) gets it before the panel
    // switcher does; otherwise those actions would be unreachable.
    const bool panel_digit = (c >= '0' && c <= '5');
    if (panel_digit && g_active_panel != Panel::General)
    {
        const PanelKeyFn fn = g_panels[static_cast<u32>(g_active_panel)].key;
        if (fn != nullptr && fn(c))
            return true;
    }
    // Panel-switcher number keys, for every digit the active panel
    // did not claim. '0' switches back to the General panel;
    // '1'..'5' route to Display / Sound / Keyboard / Mouse /
    // Date-Time. The General panel's existing chars ('t' / 'h' /
    // '-' / '+' / '0') overlap on '0' -- but '0' has the same
    // semantics in both contexts ("reset to default") so the alias
    // is intentional.
    if (panel_digit)
    {
        const u32 idx = static_cast<u32>(c - '0');
        if (idx < static_cast<u32>(Panel::kCount))
        {
            g_active_panel = static_cast<Panel>(idx);
        }
        // Don't return here — '0' should still reach the
        // General-panel reset action. Other digits are
        // panel-only keystrokes.
        if (c != '0')
            return true;
    }
    if (!panel_digit && g_active_panel != Panel::General)
    {
        const PanelKeyFn fn = g_panels[static_cast<u32>(g_active_panel)].key;
        if (fn != nullptr && fn(c))
            return true;
        // Fall through to General handling for unhandled keys
        // — keeps Theme cycle / opacity always reachable.
    }
    return DispatchByChar(c);
}

Panel SettingsActivePanel()
{
    return g_active_panel;
}

void SettingsSetActivePanel(Panel p)
{
    if (static_cast<u32>(p) < static_cast<u32>(Panel::kCount))
        g_active_panel = p;
}

void SettingsRegisterPanel(Panel p, PanelDrawFn draw, PanelKeyFn key)
{
    const u32 idx = static_cast<u32>(p);
    if (idx >= static_cast<u32>(Panel::kCount))
        return;
    g_panels[idx].draw = draw;
    g_panels[idx].key = key;
}

void SettingsRegisterPanelInput(Panel p, PanelMouseFn mouse, PanelContentMetricsFn metrics)
{
    const u32 idx = static_cast<u32>(p);
    if (idx >= static_cast<u32>(Panel::kCount))
        return;
    g_panels[idx].mouse = mouse;
    g_panels[idx].metrics = metrics;
}

duetos::u32 SettingsPanelScrollY(Panel p)
{
    const u32 idx = static_cast<u32>(p);
    if (idx >= static_cast<u32>(Panel::kCount))
        return 0U;
    return g_panel_scroll_y[idx];
}

void SettingsSetPanelScrollY(Panel p, duetos::u32 scroll_y)
{
    const u32 idx = static_cast<u32>(p);
    if (idx >= static_cast<u32>(Panel::kCount))
        return;
    g_panel_scroll_y[idx] = scroll_y;
}

void SettingsOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (dz == 0 || g_state.handle == kWindowInvalid)
        return;
    u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;

    u32 cur_x = 0, cur_y = 0;
    duetos::drivers::video::CursorPosition(&cur_x, &cur_y);

    // Wheel directly over the top tab strip switches smoothly across Settings tabs.
    const u32 strip_x = (client_w > kReadoutX) ? (client_x + kReadoutX) : client_x;
    if (cur_x >= strip_x && cur_x < client_x + client_w && cur_y >= client_y && cur_y < client_y + kTabStripH)
    {
        g_active_panel = StepSettingsTabByWheel(g_active_panel, dz);
        return;
    }

    const u32 idx = static_cast<u32>(g_active_panel);
    if (idx >= static_cast<u32>(Panel::kCount))
        return;
    u32 sx = 0, sy = 0, sw = 0, sh = 0;
    ComputeSubPanelRect(client_x, client_y, client_w, client_h, &sx, &sy, &sw, &sh);
    u32 total_h = 0, view_h = 0;
    if (g_active_panel == Panel::General)
    {
        ComputeGeneralBodyMetrics(sh, &total_h, &view_h);
    }
    else if (g_panels[idx].metrics != nullptr)
    {
        g_panels[idx].metrics(sw, sh, &total_h, &view_h);
    }
    const bool fine = (modifiers & duetos::drivers::input::kKeyModShift) != 0U;
    g_panel_scroll_y[idx] = StepSettingsPanelScrollY(g_panel_scroll_y[idx], total_h, view_h, dz, fine);
}

void SettingsSelfTest()
{
    using duetos::arch::SerialWrite;

    // Capture the live theme BEFORE any dispatch so the restore
    // at the bottom puts it back faithfully. The `'h'` (high-
    // contrast) and `'0'` (default = Classic) dispatches and the
    // explicit DispatchById path all mutate g_current as a side
    // effect; capturing `start` after them would silently leave
    // the desktop on whichever theme the last dispatch happened
    // to set — which is what made every kernel cmdline
    // `theme=…` boot land on Classic regardless of the boot
    // selection (the boot self-test fires AFTER cmdline-driven
    // ThemeSet but before the user can ever interact).
    const auto start = ThemeCurrentId();

    // Verify char dispatch covers every documented key. We don't
    // assert side effects on the live theme/opacity state — those
    // are observed externally. Just ensure dispatch returns true
    // for the documented chars and false otherwise.
    bool ok = true;
    ok = ok && DispatchByChar('t');
    ok = ok && DispatchByChar('h');
    ok = ok && DispatchByChar('-');
    ok = ok && DispatchByChar('+');
    ok = ok && DispatchByChar('0');
    ok = ok && !DispatchByChar('z');

    // Verify cycle round-trips: ThemeCycle 9 times returns to the
    // same id. The DoThemeNext path goes through the same code
    // path the next-button click takes.
    const auto cycle_start = ThemeCurrentId();
    for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
    {
        DoThemeNext();
    }
    ok = ok && (ThemeCurrentId() == cycle_start);

    // Verify id dispatch range gates correctly.
    ok = ok && !DispatchById(kIdBase - 1);
    ok = ok && !DispatchById(kIdBase + kIdCount);
    ok = ok && DispatchById(kIdBase);

    // Restore the boot-time theme so the live desktop is
    // unchanged. ThemeApplyToAll re-publishes the palette into
    // every chrome owner that may have re-coloured during the
    // test dispatches above.
    ThemeSet(start);
    ThemeApplyToAll();

    // Pass D: drive a synthetic click on the DSP tab button via
    // the WidgetGroup dispatch chain. Each tab trampoline just
    // flips g_active_panel directly, so the test verifies the
    // dispatch path is wired end-to-end AND that the click
    // actually mutates the active-panel state. Save / restore the
    // panel so the live desktop is unchanged when the test
    // returns.
    const Panel saved_panel = g_active_panel;
    BindSettingsOnce();
    // Anchor the tab strip at (0, 22, 380, 318) — same shape
    // boot_bringup.cpp registers the live Settings window with
    // (380x340 minus 22 px title bar). The DSP tab is index 1.
    RebindSettingsBounds(0U, 22U, 380U, 318U);
    g_active_panel = Panel::General;
    const u32 dx = kReadoutX + kTabPadX + 1U * (kTabBtnW + kTabBtnGap) + kTabBtnW / 2U;
    const u32 dy = 22U + kTabStripH / 2U;
    const Event d_move{EventKind::MouseMove, dx, dy, 0U, 0U};
    const Event d_down{EventKind::MouseDown, dx, dy, 0U, 0U};
    const Event d_up{EventKind::MouseUp, dx, dy, 0U, 0U};
    ok = ok && (g_settings.DispatchEvent(d_move) == EventResult::Consumed);
    ok = ok && (g_settings.DispatchEvent(d_down) == EventResult::Consumed);
    ok = ok && (g_settings.DispatchEvent(d_up) == EventResult::Consumed);
    ok = ok && (g_active_panel == Panel::Display);

    // Footer-text composer must produce non-empty text for any
    // panel. Mutating g_active_panel here is fine — restored
    // below as part of saved_panel.
    RefreshSettingsFooter();
    ok = ok && (g_footer_text[0] != '\0');

    // Verify smooth tab-wheel stepping helper moves General -> Display -> General cleanly.
    ok = ok && (StepSettingsTabByWheel(Panel::General, -1) == Panel::Display);
    ok = ok && (StepSettingsTabByWheel(Panel::Display, 1) == Panel::General);

    // A closed Settings window is only hidden, and its client rectangle is
    // still where it was: a click there belongs to whatever is on screen at
    // that point, never to Settings. Drive a full click on the Display tab
    // through the real pointer entry while the window is hidden.
    if (g_state.handle != kWindowInvalid)
    {
        using duetos::drivers::input::kMouseButtonLeft;
        u32 wx = 0, wy = 0, ww = 0, wh = 0;
        if (duetos::drivers::video::WindowGetClientRect(g_state.handle, &wx, &wy, &ww, &wh) && ww != 0U && wh != 0U)
        {
            const u32 tab_x = wx + kReadoutX + kTabPadX + 1U * (kTabBtnW + kTabBtnGap) + kTabBtnW / 2U;
            const u32 tab_y = wy + kTabStripH / 2U;
            const bool was_visible = duetos::drivers::video::WindowIsVisible(g_state.handle);
            const auto was_active = duetos::drivers::video::WindowActive();
            const bool saved_prev_left = g_prev_left_down;

            duetos::drivers::video::WindowSetVisible(g_state.handle, false);
            g_active_panel = Panel::General;
            g_prev_left_down = false;
            SettingsMouseInput(tab_x, tab_y, kMouseButtonLeft);
            SettingsMouseInput(tab_x, tab_y, 0U);
            if (g_active_panel != Panel::General)
            {
                ok = false;
                SerialWrite("[settings] self-test: a hidden Settings window took a click\n");
            }

            duetos::drivers::video::WindowSetVisible(g_state.handle, true);
            if (duetos::drivers::video::WindowTopmostAt(tab_x, tab_y) == g_state.handle)
            {
                g_active_panel = Panel::General;
                SettingsMouseInput(tab_x, tab_y, kMouseButtonLeft);
                SettingsMouseInput(tab_x, tab_y, 0U);
                if (g_active_panel != Panel::Display)
                {
                    ok = false;
                    SerialWrite("[settings] self-test: a visible, topmost Settings window lost a click\n");
                }
                SerialWrite("[settings] self-test: pointer gate legs ran (hidden + topmost)\n");
            }
            else
            {
                SerialWrite("[settings] self-test: pointer gate legs ran (hidden only; window is covered)\n");
            }

            duetos::drivers::video::WindowSetVisible(g_state.handle, was_visible);
            duetos::drivers::video::WindowRestoreActive(was_active);
            g_prev_left_down = saved_prev_left;
        }
    }

    g_active_panel = saved_panel;

    g_self_test_passed = ok;
    if (ok)
    {
        SerialWrite("[settings] self-test OK (dispatch, theme-cycle, tab-click, footer-refresh)\n");
        SerialWrite("[settings-selftest] PASS\n");
    }
    else
    {
        SerialWrite("[settings] self-test FAILED\n");
        SerialWrite("[settings-selftest] FAIL\n");
    }
}

bool SettingsSelfTestPassed()
{
    return g_self_test_passed;
}

void SettingsMouseInput(u32 cx, u32 cy, u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_state.handle == kWindowInvalid)
        return;
    u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    // Every packet comes here, whatever is on screen, and the client
    // rectangle above exists for a hidden (closed) or covered window too.
    // Settings owns the point only while it is the visible, topmost window
    // there (WindowTopmostAt skips hidden windows) -- the same rule the
    // widget table applies to window-owned buttons.
    const bool owns_point = duetos::drivers::video::WindowTopmostAt(cx, cy) == g_state.handle;
    const bool inside_window =
        owns_point && (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);

    // A press belongs to Settings only when it lands in the client area
    // Settings owns. That press latches the gesture: the drag that follows
    // keeps its real coordinates even outside the window (the brightness
    // bar is dragged that way). Anything else is routed to a point no
    // control covers, so hover and pressed states clear and nothing fires.
    if (press_edge)
        g_press_owned = inside_window;
    const bool gesture_owned = g_press_owned && (left_down || release_edge);
    // The release that ends an owned gesture still has to land on a point
    // Settings owns: a window that came up over the control meanwhile wins.
    const bool point_valid = release_edge ? (g_press_owned && owns_point) : (inside_window || gesture_owned);
    if (release_edge)
        g_press_owned = false;
    if (!point_valid && !release_edge && !g_pointer_was_valid)
        return; // not ours and nothing left to clear: the common case for every other window
    g_pointer_was_valid = point_valid;

    constexpr u32 kNowhere = 0xFFFFFFFFU;
    const u32 px = point_valid ? cx : kNowhere;
    const u32 py = point_valid ? cy : kNowhere;

    BindSettingsOnce();
    ApplySettingsPalette();
    RebindSettingsBounds(client_x, client_y, client_w, client_h);

    {
        const Event m{EventKind::MouseMove, px, py, 0U, 0U};
        g_settings.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        const Event d{EventKind::MouseDown, px, py, 0U, 0U};
        g_settings.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // tab strip and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, px, py, 0U, 0U};
        g_settings.DispatchEvent(u);
    }

    if (g_active_panel != Panel::General)
    {
        const PanelSlot& s = g_panels[static_cast<u32>(g_active_panel)];
        if (s.mouse != nullptr)
        {
            u32 sx = 0, sy = 0, sw = 0, sh = 0;
            ComputeSubPanelRect(client_x, client_y, client_w, client_h, &sx, &sy, &sw, &sh);
            if (sw >= 24U && sh >= 24U)
                s.mouse(sx, sy, sw, sh, px, py, press_edge && inside_window, release_edge, left_down && gesture_owned);
        }
    }
}

} // namespace duetos::apps::settings
