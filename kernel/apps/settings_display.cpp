#include "apps/settings.h"

#include "apps/settings_saved_mode.h"

#include "accessibility/a11y_compositor.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/menu_dispatch.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/modeset.h"
#include "drivers/power/backlight.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/contrast.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk.h"
#include "drivers/video/theme.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/widget.h"
#include "i18n/ime_input_bridge.h"
#include "i18n/live_ui_hooks.h"
#include "i18n/locale_table.h"
#include "log/klog.h"

namespace duetos::apps::settings
{

namespace
{

using duetos::drivers::video::BlendOver;
using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::ThemeCurrentId;
using duetos::drivers::video::ThemeId;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

static_assert(kThemeSwatches[0].theme_id == static_cast<u8>(ThemeId::Duet), "Swatch 0 must map to Duet");
static_assert(kThemeSwatches[1].theme_id == static_cast<u8>(ThemeId::DuetLight), "Swatch 1 must map to DuetLight");
static_assert(kThemeSwatches[2].theme_id == static_cast<u8>(ThemeId::DuetClassic), "Swatch 2 must map to DuetClassic");
static_assert(kThemeSwatches[3].theme_id == static_cast<u8>(ThemeId::Slate10), "Swatch 3 must map to Slate10");
static_assert(kThemeSwatches[4].theme_id == static_cast<u8>(ThemeId::Amber), "Swatch 4 must map to Amber");
static_assert(kThemeSwatches[5].theme_id == static_cast<u8>(ThemeId::HighContrast),
              "Swatch 5 must map to HighContrast");

constinit char g_disp_header[64] = "DISPLAY";
constinit char g_disp_footer[128] = "Swatch: theme  [-/+]: bright  B/W/Y/U: DPMS";

constinit auto g_settings_display = MakeWidgetGroup(AppLabel{}, AppLabel{});

constinit bool g_settings_display_bound = false;
constinit bool g_settings_display_self_test_passed = false;
constinit u32 g_hovered_swatch = kThemeSwatchCount;
constinit u32 g_pressed_swatch = kThemeSwatchCount;

enum class BrightnessBtn : u8
{
    None = 0,
    Minus = 1,
    Plus = 2,
};

constinit BrightnessBtn g_hovered_bright_btn = BrightnessBtn::None;
constinit BrightnessBtn g_pressed_bright_btn = BrightnessBtn::None;
constinit bool g_hovered_bright_bar = false;
constinit bool g_bright_bar_dragging = false;
constinit u8 g_bright_drag_last_pct = duetos::drivers::power::kBacklightLevelUnknown;

// Duet Aero Studio scrollable section (below DPMS row so legacy swatch/brightness
// geometry tested by test_settings_theme_swatches.cpp & SettingsDisplaySelfTest stays exact).
constexpr u32 kAeroSwatchCount = 2U;
constexpr u32 kAeroToggleCount = 4U;
constexpr u32 kAeroToggleH = 20U;
constexpr u32 kAeroToggleGap = 6U;
constexpr u32 kAeroStudioSectionH = 126U;

constexpr ThemeSwatchCard kAeroSwatches[kAeroSwatchCount] = {
    {static_cast<u8>(ThemeId::DuetAero), true, "Duet Aero", 0x00070D19U, 0x000F1624U, 0x001E3A5FU, 0x0038BDF8U,
     0x002DD4BFU, 0x0007101FU, 0x00344A6CU},
    {static_cast<u8>(ThemeId::DuetAeroLight), true, "Duet Aero Light", 0x00D8E8FAU, 0x00DCEAF8U, 0x00D6E6FAU,
     0x000D9488U, 0x00D97706U, 0x00D0E2F8U, 0x0094A3B8U},
};

constinit u32 g_hovered_aero_swatch = kAeroSwatchCount;
constinit u32 g_pressed_aero_swatch = kAeroSwatchCount;
constinit u32 g_hovered_aero_toggle = kAeroToggleCount;
constinit u32 g_pressed_aero_toggle = kAeroToggleCount;

// Scrollable Language & Accessibility quick-toggle section (strictly below
// kAeroStudioSectionH so all legacy theme-swatch / brightness / modeset /
// Aero Studio geometry stays unchanged).
// Toggles sit two per row: 0 locale, 1 screen reader, 2 on-screen keyboard.
// The OSK toggle is a button (not only the O key) because the users who need
// the OSK cannot press a key to get it.
constexpr u32 kFirstNarratorButton = 3U;
constexpr u32 kNarratorButtonCount = 4U;
constexpr char kNarratorKeys[kNarratorButtonCount] = {'d', 'f', 'c', 'v'};
constexpr u32 kLangA11yToggleCount = kFirstNarratorButton + kNarratorButtonCount;
constexpr u32 kLangA11yToggleCols = 2U;
constexpr u32 kLangA11yToggleRows = (kFirstNarratorButton + kLangA11yToggleCols - 1U) / kLangA11yToggleCols;
constexpr u32 kLangA11yToggleLocale = 0U;
constexpr u32 kLangA11yToggleReader = 1U;
constexpr u32 kLangA11yToggleOsk = 2U;
constexpr u32 kLangA11yToggleH = 20U;
constexpr u32 kLangA11yToggleGap = 6U;
// Preserve the existing toggle and hint positions. Each narrator value
// heads a pair of buttons on its own row, sharing the same scroll offset.
constexpr u32 kLangA11yHintY =
    16U + kLangA11yToggleRows * kLangA11yToggleH + (kLangA11yToggleRows - 1U) * kLangA11yToggleGap + 4U;
constexpr u32 kNarratorY = kLangA11yHintY + 16U;
constexpr u32 kNarratorRowH = 16U + kLangA11yToggleH + kLangA11yToggleGap;
constexpr u32 kLangA11ySectionH = kNarratorY + 2U * kNarratorRowH;
constexpr u32 kSettingsA11yFallbackWindowId = 0x5E77U;
constexpr u32 kSettingsScreenReaderWidgetId = 0x2090U;
constexpr u32 kSettingsOskWidgetId = 0x2091U;
constexpr u32 kSettingsRateWidgetId = 0x2092U;
constexpr u32 kSettingsVolumeWidgetId = 0x2093U;

constexpr const char* kSettingsLocaleTags[duetos::i18n::kLocaleCount] = {
    "en-US", "es-ES", "fr-FR", "de-DE", "ja-JP",
};

constinit u32 g_hovered_lang_a11y_toggle = kLangA11yToggleCount;
constinit u32 g_pressed_lang_a11y_toggle = kLangA11yToggleCount;

constexpr u32 kDispHeaderH = 14U;
constexpr u32 kDispFooterH = 12U;
constexpr u32 kGridVirtualY = 44U;
constexpr u32 kBrightnessVirtualY = kGridVirtualY + SwatchGridTotalHeight() + 8U;
constexpr u32 kBrightnessCtrlVirtualY = kBrightnessVirtualY + 17U;
constexpr u32 kBrightnessHintVirtualY = kBrightnessVirtualY + 36U;
constexpr u32 kBrightnessSectionH = 48U;
constexpr u32 kModeListVirtualY = kBrightnessVirtualY + kBrightnessSectionH + 8U;
// The action line under the mode list ("Apply selected", or the line of a
// trial): its pitch, its shape and its hit rectangle, in Draw and in Mouse.
// Twice a row's 12 px: it is the one control of the list, and for ten seconds
// the one that keeps the screen the user sees.
constexpr u32 kModeActionH = 24U;
// Above it, clear of the last row, whose 13 px text reaches below its 12 px;
// and below it, clear of the bitmap font's next line, which starts at its top.
constexpr u32 kModeActionGap = 4U;
// The line of a trial has a bar in the warning colour on its leading edge.
// Both lines start their text here, clear of it, so that the text does not
// jump when a trial begins or ends.
constexpr u32 kTrialBarW = 3U;
constexpr u32 kTrialTextInset = 12U;

struct BrightnessControlLayout
{
    bool valid;
    u32 row_y;
    u32 minus_x;
    u32 minus_w;
    u32 bar_x;
    u32 bar_y;
    u32 bar_w;
    u32 bar_h;
    u32 plus_x;
    u32 plus_w;
    u32 btn_h;
};

BrightnessControlLayout ComputeBrightnessControlLayout(u32 x, u32 body_y0, u32 body_y1, u32 w, u32 scroll_y)
{
    BrightnessControlLayout out{};
    constexpr u32 kBtnW = 22U;
    constexpr u32 kBtnH = 16U;
    constexpr u32 kGap = 5U;
    constexpr u32 kBarH = 10U;
    if (w <= kThemeSwatchScrollBarReserve + 2U * kBtnW + 2U * kGap + 24U)
        return out;
    const i64 row_y_s =
        static_cast<i64>(body_y0) + static_cast<i64>(kBrightnessCtrlVirtualY) - static_cast<i64>(scroll_y);
    if (row_y_s < static_cast<i64>(body_y0) || row_y_s + static_cast<i64>(kBtnH) > static_cast<i64>(body_y1))
        return out;
    const u32 usable_w = w - kThemeSwatchScrollBarReserve;
    out.valid = true;
    out.row_y = static_cast<u32>(row_y_s);
    out.minus_x = x;
    out.minus_w = kBtnW;
    out.bar_x = x + kBtnW + kGap;
    out.bar_w = usable_w - 2U * kBtnW - 2U * kGap;
    out.bar_h = kBarH;
    out.bar_y = out.row_y + (kBtnH - kBarH) / 2U;
    out.plus_x = out.bar_x + out.bar_w + kGap;
    out.plus_w = kBtnW;
    out.btn_h = kBtnH;
    return out;
}

void ShowBrightnessToast(duetos::drivers::power::BacklightOpResult res, u8 applied)
{
    using duetos::drivers::power::BacklightOpResult;
    using duetos::drivers::video::NotifyKind;
    char msg[64];
    duetos::drivers::power::BacklightFormatActionMessage(res, applied, msg, sizeof(msg));
    const NotifyKind kind = (res == BacklightOpResult::Ok)
                                ? NotifyKind::Info
                                : ((res == BacklightOpResult::Unavailable) ? NotifyKind::Warning : NotifyKind::Error);
    duetos::drivers::video::NotifyShowKind(msg, kind);
}

AppThemeSurface DisplaySurface()
{
    const auto& th = ThemeCurrent();
    const u32 raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
    return ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer,
                                  th.taskbar_bg, th.glass_alpha, th.aurora_wallpaper);
}

void DisplayBodyBounds(u32 y, u32 h, u32* body_y0, u32* body_y1, u32* view_h)
{
    *body_y0 = y + kDispHeaderH + 2U;
    *body_y1 = (h > kDispFooterH + 2U) ? (y + h - kDispFooterH - 2U) : y;
    *view_h = (*body_y1 > *body_y0) ? (*body_y1 - *body_y0) : 0U;
}

// Head list under the DPMS line: a caption plus one row per registered
// display connector (0 px when the topology has none). Read live, so the
// sections below move when a display is plugged or unplugged.
u32 DisplayHeadListHeight()
{
    const u32 heads = duetos::drivers::gpu::DisplayConnectorCount();
    return (heads == 0U) ? 0U : (14U + heads * 12U);
}

u32 AeroStudioVirtualY()
{
    using duetos::drivers::gpu::DisplayModeCount;
    using duetos::drivers::gpu::DisplayModesetAvailable;
    // The list, or the one line that says there is none; then the DPMS line
    // and a gap.
    const u32 list_h =
        DisplayModesetAvailable() ? (1U + DisplayModeCount()) * 12U + 2U * kModeActionGap + kModeActionH : 14U;
    return kModeListVirtualY + list_h + 14U + 12U + DisplayHeadListHeight();
}

u32 LangA11yVirtualY()
{
    return AeroStudioVirtualY() + kAeroStudioSectionH + 6U;
}

u32 DisplayTotalContentHeight()
{
    return LangA11yVirtualY() + kLangA11ySectionH;
}

SwatchCardPlacement ComputeLangA11yToggleRect(u32 x, u32 body_y0, u32 w, u32 idx, u32 scroll_y)
{
    if (idx >= kLangA11yToggleCount || w <= kThemeSwatchScrollBarReserve + kLangA11yToggleGap + 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const u32 usable_w = w - kThemeSwatchScrollBarReserve;
    const u32 btn_w = (usable_w - kLangA11yToggleGap) / kLangA11yToggleCols;
    if (btn_w < 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const bool narrator = idx >= kFirstNarratorButton;
    const u32 cell = narrator ? idx - kFirstNarratorButton : idx;
    const u32 col = cell % kLangA11yToggleCols;
    const u32 row = cell / kLangA11yToggleCols;
    const u32 top = narrator ? kNarratorY + row * kNarratorRowH : row * (kLangA11yToggleH + kLangA11yToggleGap);
    const i64 sx = static_cast<i64>(x) + static_cast<i64>(col * (btn_w + kLangA11yToggleGap));
    const i64 sy = static_cast<i64>(body_y0) + LangA11yVirtualY() + 16U + top - scroll_y;
    return SwatchCardPlacement{static_cast<i32>(sx), static_cast<i32>(sy), btn_w, kLangA11yToggleH, true};
}

SwatchCardPlacement ComputeAeroSwatchRect(u32 x, u32 body_y0, u32 w, u32 idx, u32 scroll_y)
{
    if (idx >= kAeroSwatchCount || w <= kThemeSwatchScrollBarReserve + kThemeSwatchGapX + 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const u32 usable_w = w - kThemeSwatchScrollBarReserve;
    const u32 card_w = (usable_w - kThemeSwatchGapX) / kAeroSwatchCount;
    if (card_w < 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const i64 sx = static_cast<i64>(x) + static_cast<i64>(idx * (card_w + kThemeSwatchGapX));
    const i64 sy =
        static_cast<i64>(body_y0) + static_cast<i64>(AeroStudioVirtualY() + 16U) - static_cast<i64>(scroll_y);
    return SwatchCardPlacement{static_cast<i32>(sx), static_cast<i32>(sy), card_w, kThemeSwatchCardH, true};
}

SwatchCardPlacement ComputeAeroToggleRect(u32 x, u32 body_y0, u32 w, u32 idx, u32 scroll_y)
{
    if (idx >= kAeroToggleCount || w <= kThemeSwatchScrollBarReserve + kAeroToggleGap + 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const u32 usable_w = w - kThemeSwatchScrollBarReserve;
    const u32 btn_w = (usable_w - kAeroToggleGap) / 2U;
    if (btn_w < 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const u32 row = idx / 2U;
    const u32 col = idx % 2U;
    const i64 sx = static_cast<i64>(x) + static_cast<i64>(col * (btn_w + kAeroToggleGap));
    const i64 sy =
        static_cast<i64>(body_y0) +
        static_cast<i64>(AeroStudioVirtualY() + 16U + kThemeSwatchCardH + 8U + row * (kAeroToggleH + kAeroToggleGap)) -
        static_cast<i64>(scroll_y);
    return SwatchCardPlacement{static_cast<i32>(sx), static_cast<i32>(sy), btn_w, kAeroToggleH, true};
}

void ClipFillRect(u32 x, i32 y, u32 w, u32 h, u32 clip_y0, u32 clip_y1, u32 rgb)
{
    if (w == 0U || h == 0U || clip_y1 <= clip_y0)
        return;
    const i64 y0 = (static_cast<i64>(y) > static_cast<i64>(clip_y0)) ? static_cast<i64>(y) : static_cast<i64>(clip_y0);
    const i64 end_req = static_cast<i64>(y) + static_cast<i64>(h);
    const i64 y1 = (end_req < static_cast<i64>(clip_y1)) ? end_req : static_cast<i64>(clip_y1);
    if (y1 <= y0)
        return;
    duetos::drivers::video::FramebufferFillRect(x, static_cast<u32>(y0), w, static_cast<u32>(y1 - y0), rgb);
}

void DrawCheckmarkBadge(u32 bx, u32 by, u32 size, u32 badge_rgb, u32 tick_rgb)
{
    duetos::drivers::video::FramebufferFillRoundRect(bx, by, size, size, 3U, badge_rgb);
    if (size < 9U)
        return;
    const u32 ox = bx + 2U;
    const u32 oy = by + 3U;
    // A two-pixel-wide tick: short stroke down-right, long stroke up-right,
    // each drawn twice one pixel apart. Lines, not hand-placed pixels, so the
    // 45-degree edges get the line primitive's anti-aliased fringe.
    const i32 tx = static_cast<i32>(ox);
    const i32 ty = static_cast<i32>(oy);
    duetos::drivers::video::FramebufferDrawLine(tx + 0, ty + 2, tx + 2, ty + 4, tick_rgb);
    duetos::drivers::video::FramebufferDrawLine(tx + 2, ty + 4, tx + 6, ty + 0, tick_rgb);
    duetos::drivers::video::FramebufferDrawLine(tx + 1, ty + 4, tx + 2, ty + 5, tick_rgb);
    duetos::drivers::video::FramebufferDrawLine(tx + 2, ty + 5, tx + 5, ty + 2, tick_rgb);
}

// ---------------------------------------------------------------
// Resolution selector + revert-timeout state (F-029).
//
// `g_sel` is the highlighted mode in the modeset list. `Apply`
// switches to it and arms a confirm window: if the user doesn't
// press K (keep) within kRevertSeconds, the next Draw() pass
// auto-reverts to the resolution that was live before Apply. This
// is the rubric's safety net — a mode that renders garbage (or an
// input-routing surprise) self-heals without the user being able
// to confirm a screen they can't see.

constexpr u64 kRevertSeconds = 10;

// Selected list index (0..DisplayModeCount()-1). Initialised lazily
// to the live mode on first Draw so the highlight starts on "current".
constinit u32 g_sel = 0;
constinit bool g_sel_init = false;
constinit u32 g_hovered_mode = 0xFFFFFFFFU;
constinit bool g_hovered_mode_action = false;
// The list moved or changed under a pointer that did not: Draw works the
// hover out again from where the pointer is (RehitModeHover).
constinit bool g_mode_hover_stale = false;
// The scroll offset of the frame before. A wheel packet composes before it
// hands the pointer to the panel, so Draw notices by itself that the list
// moved under it.
constinit u32 g_mode_hover_scroll_y = 0U;
// Set only while the boot self-test clicks the resolution rows. The rows
// are live only when a modeset backend exists, and the CI smoke boots
// without a framebuffer, so without this the row click logic would never
// run there. The self-test never applies a mode.
constinit bool g_selftest_mode_rows = false;

bool ModeListShown()
{
    return g_selftest_mode_rows || duetos::drivers::gpu::DisplayModesetAvailable();
}
// Row / action line the left button went down on (kNoModeRow / false when
// none). A release acts only on the control its own press latched, like
// every other control in Mouse(): a release alone is not a click.
constexpr u32 kNoModeRow = 0xFFFFFFFFU;
constinit u32 g_pressed_mode = kNoModeRow;
constinit bool g_pressed_mode_action = false;

// Pending-confirm state. While `g_pending`, a revert is armed for
// `g_revert_deadline_ticks` and the previous geometry is stashed.
constinit bool g_pending = false;
constinit u64 g_revert_deadline_ticks = 0;
constinit u32 g_prev_w = 0;
constinit u32 g_prev_h = 0;
// "Apply selected" turns into "Keep it?" in place, under the
// pointer. A click on that line confirms only from this tick on, so the
// second half of a double click cannot keep (and save for every boot) a mode
// the user has not seen yet; until then the line does not offer the click.
// The K key is not held back: it is not the key that applied.
constinit u64 g_keep_click_from_ticks = 0;

// The frames nothing else would give the resolution list and its trial
// (SettingsDisplayTrialFrameDue). Owed: Settings changed the resolution and
// the new surface holds no picture, or the pointer went to another row or
// off the action line. The other two are what the keep line
// read when a frame was last asked for: the whole seconds left (~0 while no
// trial is pending) and whether a click counted yet.
constinit bool g_trial_frame_owed = false;
constinit u64 g_trial_frame_seconds = ~0ULL;
constinit bool g_trial_frame_click_live = false;

// The double-click time or one second, whichever is longer: a display also
// needs a moment to show the new mode.
u64 KeepClickGuardTicks()
{
    const u64 double_click = duetos::drivers::video::WindowDoubleClickTicks();
    return double_click > ::duetos::arch::kTickFrequencyHz ? double_click : ::duetos::arch::kTickFrequencyHz;
}

// The resolution the user confirmed with Keep, or that SESSION.CFG carried
// in from the last session (`display.mode=WxH`). An applied but unconfirmed
// mode never lands here, so a mode nobody could see is never saved. The
// rules are in settings_saved_mode.h, where the host test runs them.
constinit SavedDisplayMode g_saved{};

void ApplySelectedResolutionMode()
{
    using duetos::drivers::gpu::DisplayModeAt;
    using duetos::drivers::gpu::DisplaySetModeResult;

    const auto fb = duetos::drivers::video::FramebufferGet();
    const auto& m = DisplayModeAt(g_sel);
    if (m.width == fb.width && m.height == fb.height)
    {
        duetos::drivers::video::NotifyShow("Already at that resolution.");
        return;
    }
    // Stash the live geometry so a lapsed confirm reverts to it, THEN switch.
    // Not when a confirm is already pending: the mode on screen is then one
    // nobody confirmed, and the way back stays the mode before it.
    if (!g_pending)
    {
        g_prev_w = fb.width;
        g_prev_h = fb.height;
    }
    // The windows as they are now come back with the mode (widget.h).
    duetos::drivers::video::DesktopLayoutHoldBegin();
    // Switches and re-lays the windows out (widget.h).
    bool frame_lost = false;
    const DisplaySetModeResult mode_res = duetos::drivers::video::DesktopSetResolution(m.width, m.height, &frame_lost);
    // The new surface is black until somebody composes. The key reader does
    // after every key; a mouse packet composes only for what it knows about.
    g_trial_frame_owed = g_trial_frame_owed || frame_lost;
    // The win-timer task sleeps until the deadlines it knew when it last ran.
    duetos::drivers::video::WindowCadenceKick();
    const bool applied =
        mode_res == DisplaySetModeResult::kApplied || mode_res == DisplaySetModeResult::kAppliedDegradedMirrors;
    if (applied)
    {
        // The windows moved and the pointer did not: the row it was last
        // seen on is one of the old layout.
        g_hovered_mode = 0xFFFFFFFFU;
        g_hovered_mode_action = false;
        g_mode_hover_stale = true;
    }
    if (applied && m.width == g_prev_w && m.height == g_prev_h)
    {
        // Applied by hand, during a trial, the mode the trial began on:
        // nothing is left to confirm.
        g_pending = false;
        duetos::drivers::video::DesktopLayoutHoldDrop();
        duetos::drivers::video::NotifyShow("Went back to the earlier resolution.");
    }
    else if (applied)
    {
        g_pending = true;
        g_revert_deadline_ticks = ::duetos::arch::TimerTicks() + kRevertSeconds * ::duetos::arch::kTickFrequencyHz;
        g_keep_click_from_ticks = ::duetos::arch::TimerTicks() + KeepClickGuardTicks();
        // It names the key for a user who is not looking at the keep line,
        // so it stays as long as the trial does. Every way out of the trial
        // puts its own toast in its place.
        duetos::drivers::video::NotifyShowKindFor(mode_res == DisplaySetModeResult::kAppliedDegradedMirrors
                                                      ? "Resolution applied (mirror degraded). Press K to keep it."
                                                      : "Resolution applied. Press K to keep it.",
                                                  duetos::drivers::video::NotifyKind::Info,
                                                  static_cast<u32>(kRevertSeconds));
    }
    else
    {
        if (!g_pending)
            duetos::drivers::video::DesktopLayoutHoldDrop();
        duetos::drivers::video::NotifyShow("The resolution could not be changed.");
    }
}

void KeepPendingResolutionMode()
{
    using duetos::drivers::gpu::DisplayCurrentModeIndex;
    using duetos::drivers::gpu::DisplayModeCount;

    if (!g_pending)
        return;
    g_pending = false;
    g_mode_hover_stale = true; // the action line is another one now
    // The layout on screen is the user's now; nothing is given back later.
    duetos::drivers::video::DesktopLayoutHoldDrop();
    g_sel = DisplayCurrentModeIndex();
    if (g_sel >= DisplayModeCount())
        g_sel = 0;
    // Confirmed: this is the mode the next boot comes back to. The 1 Hz
    // session autosave writes it (no disk I/O under CompositorLock here).
    const auto fb = duetos::drivers::video::FramebufferGet();
    SavedModeKeep(g_saved, fb.width, fb.height);
    // The boot self-test clicks Keep for real; it must not leave a toast
    // in the notification history of every boot.
    if (!g_selftest_mode_rows)
        duetos::drivers::video::NotifyShow("Resolution kept.");
}

// The compositor side of the after-boot restore (settings_saved_mode.h).
struct SavedModeBackend
{
    bool frame_lost = false;

    static bool DesktopOwnsScreen()
    {
        return duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Desktop;
    }
    static void Geometry(u32* width, u32* height)
    {
        const auto fb = duetos::drivers::video::FramebufferGet();
        *width = fb.width;
        *height = fb.height;
    }
    static bool ModesetAvailable() { return duetos::drivers::gpu::DisplayModesetAvailable(); }
    bool SetMode(u32 width, u32 height)
    {
        using duetos::drivers::gpu::DisplaySetModeResult;
        const DisplaySetModeResult res = duetos::drivers::video::DesktopSetResolution(width, height, &frame_lost);
        return res == DisplaySetModeResult::kApplied || res == DisplaySetModeResult::kAppliedDegradedMirrors;
    }
};

// Boot: bring back the resolution the last session kept. Runs from the
// ui-ticker (CompositorLock held, outside a compose), once the desktop is
// the visible surface. True iff the screen lost its picture.
bool RestoreSavedModeTick()
{
    SavedModeBackend backend;
    switch (SavedModeRestoreTick(backend, g_saved, g_pending))
    {
    case SavedModeStep::kApplied:
        g_sel = duetos::drivers::gpu::DisplayCurrentModeIndex();
        if (g_sel >= duetos::drivers::gpu::DisplayModeCount())
            g_sel = 0;
        g_sel_init = true;
        KLOG_INFO("settings/display", "saved resolution restored");
        break;
    case SavedModeStep::kForgotten:
        KLOG_WARN("settings/display", "saved resolution did not apply; forgetting it");
        break;
    case SavedModeStep::kNothingOwed:
    case SavedModeStep::kWaiting:
    case SavedModeStep::kSettled:
        break;
    }
    return backend.frame_lost;
}

// Seconds remaining until auto-revert, clamped to [0, kRevertSeconds].
u64 RevertSecondsLeft()
{
    if (!g_pending)
        return 0;
    const u64 now = ::duetos::arch::TimerTicks();
    if (now >= g_revert_deadline_ticks)
        return 0;
    const u64 ticks_left = g_revert_deadline_ticks - now;
    return (ticks_left + ::duetos::arch::kTickFrequencyHz - 1) / ::duetos::arch::kTickFrequencyHz;
}

AppLabel& DspHeader()
{
    return g_settings_display.chain.head;
}
AppLabel& DspFooter()
{
    return g_settings_display.chain.tail.head;
}

void AppendStr(char* out, u32 cap, u32* o, const char* s);

void RefreshLocalizedChromeLabels()
{
    const duetos::i18n::LocaleId loc = duetos::i18n::GetSessionLocale(0U);

    u32 ho = 0U;
    AppendStr(g_disp_header, static_cast<u32>(sizeof(g_disp_header)), &ho,
              duetos::i18n::LookupString(loc, duetos::i18n::MsgId::Settings));
    AppendStr(g_disp_header, static_cast<u32>(sizeof(g_disp_header)), &ho, " - DISPLAY [");
    AppendStr(g_disp_header, static_cast<u32>(sizeof(g_disp_header)), &ho, duetos::i18n::LocaleTag(loc));
    AppendStr(g_disp_header, static_cast<u32>(sizeof(g_disp_header)), &ho, "]");
    g_disp_header[ho] = '\0';

    u32 fo = 0U;
    AppendStr(g_disp_footer, static_cast<u32>(sizeof(g_disp_footer)), &fo, "L:Lang  R:Reader  O:OSK  [-/+]:Bright");
    g_disp_footer[fo] = '\0';
}

u32 ResolveSettingsA11yWindowId()
{
    const u32 pub = duetos::drivers::video::WindowPublicHandle(SettingsWindow());
    return (pub != 0U) ? pub : kSettingsA11yFallbackWindowId;
}

u32 EnsureSettingsA11yCheckboxRegistered(bool* out_created_window = nullptr)
{
    using duetos::accessibility::A11yRect;
    using duetos::accessibility::A11yRole;
    using duetos::accessibility::GlobalA11yCompositor;
    using duetos::accessibility::kA11yStateChecked;
    using duetos::accessibility::kA11yStateNone;
    using duetos::accessibility::kInvalidNodeId;

    auto& a11y = GlobalA11yCompositor();
    const u32 win_id = ResolveSettingsA11yWindowId();
    bool created_win = false;
    if (a11y.ResolveNode(win_id) == kInvalidNodeId)
    {
        if (a11y.RegisterWindowLocalized(win_id, 0U, duetos::i18n::MsgId::Settings, A11yRect{0, 0, 480U, 360U}) !=
            kInvalidNodeId)
        {
            created_win = true;
        }
    }
    if (a11y.ResolveNode(win_id, kSettingsScreenReaderWidgetId) == kInvalidNodeId)
    {
        const u32 states = duetos::i18n::UiNarratorOutputEnabled() ? kA11yStateChecked : kA11yStateNone;
        const char* sr_lbl =
            duetos::i18n::LookupString(duetos::i18n::GetSessionLocale(0U), duetos::i18n::MsgId::AccessScreenReader);
        if (a11y.RegisterWidget(win_id, kSettingsScreenReaderWidgetId, A11yRole::CheckBox, sr_lbl,
                                A11yRect{0, 0, 180U, 20U}, states) != kInvalidNodeId)
        {
            (void)a11y.BindLocalizedLabel(win_id, kSettingsScreenReaderWidgetId, 0U,
                                          duetos::i18n::MsgId::AccessScreenReader);
        }
    }
    if (a11y.ResolveNode(win_id, kSettingsOskWidgetId) == kInvalidNodeId)
    {
        const u32 states = duetos::drivers::video::OskIsVisible() ? kA11yStateChecked : kA11yStateNone;
        const char* osk_lbl =
            duetos::i18n::LookupString(duetos::i18n::GetSessionLocale(0U), duetos::i18n::MsgId::AccessOnScreenKeyboard);
        if (a11y.RegisterWidget(win_id, kSettingsOskWidgetId, A11yRole::CheckBox, osk_lbl, A11yRect{0, 26, 180U, 20U},
                                states) != kInvalidNodeId)
        {
            (void)a11y.BindLocalizedLabel(win_id, kSettingsOskWidgetId, 0U,
                                          duetos::i18n::MsgId::AccessOnScreenKeyboard);
        }
    }
    if (out_created_window != nullptr)
    {
        *out_created_window = created_win;
    }
    return win_id;
}

void CycleSettingsDisplayLocale(bool emit_cue = true)
{
    const duetos::i18n::LocaleId cur = duetos::i18n::GetSessionLocale(0U);
    const u32 next_idx = static_cast<u32>(duetos::i18n::NextUiSelectableLocale(cur));
    (void)EnsureSettingsA11yCheckboxRegistered();
    (void)duetos::i18n::ApplySettingsLocaleSelection(0U, kSettingsLocaleTags[next_idx], true);
    (void)duetos::i18n::UiDrainNarrationsToCue(emit_cue);
    RefreshLocalizedChromeLabels();

    if (emit_cue)
    {
        char toast[64];
        u32 to = 0U;
        AppendStr(toast, static_cast<u32>(sizeof(toast)), &to, "Locale: ");
        AppendStr(toast, static_cast<u32>(sizeof(toast)), &to, kSettingsLocaleTags[next_idx]);
        toast[to] = '\0';
        duetos::drivers::video::NotifyShow(toast);
    }
}

void ToggleSettingsDisplayScreenReader(bool emit_cue = true)
{
    // "Screen reader" as the user sees it is narrator output: the caption
    // strip. The compositor's utterance queue is on from boot, so keying the
    // toggle off that flag made the first press turn everything OFF. On now
    // means queue on + captions on; Off turns captions off and leaves the
    // queue (and its audio cues) at the boot default.
    auto& a11y = duetos::accessibility::GlobalA11yCompositor();
    const bool next_enabled = !duetos::i18n::UiNarratorOutputEnabled();
    const u32 win_id = EnsureSettingsA11yCheckboxRegistered();
    if (next_enabled)
    {
        duetos::i18n::UiSetNarratorOutputEnabled(true);
        // Forces the queue on, checks the box and queues the announcement,
        // which the drain below publishes as the first caption.
        (void)a11y.SyncScreenReaderToggle(win_id, kSettingsScreenReaderWidgetId, true);
        (void)duetos::i18n::UiNotifyWidgetFocused(win_id, kSettingsScreenReaderWidgetId,
                                                  duetos::accessibility::A11yRole::CheckBox, "Screen reader");
        (void)duetos::i18n::UiDrainNarrationsToCue(emit_cue);
    }
    else
    {
        duetos::i18n::UiSetNarratorOutputEnabled(false);
        (void)a11y.SetWidgetStates(win_id, kSettingsScreenReaderWidgetId, duetos::accessibility::kA11yStateNone);
        (void)duetos::i18n::UiDrainNarrationsToCue(false);
    }
    RefreshLocalizedChromeLabels();
    if (emit_cue)
    {
        duetos::drivers::video::NotifyShow(next_enabled ? "Screen Reader: On" : "Screen Reader: Off");
    }
}

// Settings entry point for the on-screen keyboard: the O key and the
// clickable toggle both land here. The toggle itself (toast + serial line) is
// OskToggleWithNotice, shared with Ctrl+Alt+O and the menu action. The caller
// (SettingsFeedChar / the mouse reader) holds CompositorLock.
void ToggleSettingsDisplayOsk(bool emit_cue = true)
{
    using duetos::accessibility::kA11yStateChecked;
    using duetos::accessibility::kA11yStateNone;
    const u32 win_id = EnsureSettingsA11yCheckboxRegistered();
    const bool on = duetos::drivers::video::OskToggleWithNotice(emit_cue);
    (void)duetos::accessibility::GlobalA11yCompositor().SetWidgetStates(win_id, kSettingsOskWidgetId,
                                                                        on ? kA11yStateChecked : kA11yStateNone);
    // Publish the state change as a caption (non-blocking: the caller holds
    // CompositorLock).
    (void)duetos::i18n::UiDrainNarrationsDeferred();
}

void BindSettingsDisplayOnce()
{
    RefreshLocalizedChromeLabels();
    const AppThemeSurface surf = DisplaySurface();

    AppLabel& h = DspHeader();
    h.text = g_disp_header;
    h.role = ChromeTextRole::Body;
    h.weight = ChromeTextWeight::Bold;
    h.fg_rgb = surf.fg;
    h.bg_rgb = surf.bg;
    h.align_left = true;

    AppLabel& f = DspFooter();
    f.text = g_disp_footer;
    f.role = ChromeTextRole::Caption;
    f.weight = ChromeTextWeight::Regular;
    f.fg_rgb = surf.footer_fg;
    f.bg_rgb = surf.bg;
    f.align_left = true;
    g_settings_display_bound = true;
}

void RebindSettingsDisplayBounds(u32 x, u32 y, u32 w, u32 h)
{
    DspHeader().bounds = Rect{x, y, w, kDispHeaderH};
    const u32 fy = (h > kDispFooterH) ? y + h - kDispFooterH : y;
    DspFooter().bounds = Rect{x, fy, w, kDispFooterH};
}

// Decimal-render `v` into `out` at offset `*o`, capped at
// `cap - 1` chars.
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
    {
        out[(*o)++] = tmp[--n];
    }
}

void AppendStr(char* out, u32 cap, u32* o, const char* s)
{
    const char* const src = s;
    while (*s != '\0' && *o + 1 < cap)
    {
        out[(*o)++] = *s++;
    }
    // Cut by the cap: do not leave half a UTF-8 sequence in the label.
    const u32 copied = static_cast<u32>(s - src);
    *o -= copied - duetos::util::Utf8BackOffToBoundary(src, copied);
}

// Read through to the engine on every paint, including after a shell change.
// Return the numeric part for the accessibility tree's value field.
const char* NarratorLabel(NarratorSetting setting, char* line, u32 cap)
{
    using namespace duetos::accessibility::speech;
    const bool rate = setting == NarratorSetting::Rate;
    u32 pos = 0U;
    AppendStr(line, cap, &pos, rate ? "Narrator rate " : "Narrator volume ");
    const char* value = line + pos;
    AppendDec(line, cap, &pos, rate ? SpeechRate() : SpeechVolume());
    AppendStr(line, cap, &pos, "%");
    line[pos] = '\0';
    return value;
}

bool AdjustNarrator(char key)
{
    const NarratorSetting setting = StepNarrator(key);
    if (setting == NarratorSetting::None)
        return false;
    char line[32];
    const char* value = NarratorLabel(setting, line, sizeof(line));
    duetos::drivers::video::NotifyShow(line);
    const bool rate = setting == NarratorSetting::Rate;
    (void)duetos::i18n::UiNotifyWidgetValueChanged(
        ResolveSettingsA11yWindowId(), rate ? kSettingsRateWidgetId : kSettingsVolumeWidgetId,
        duetos::accessibility::A11yRole::Label, rate ? "Narrator rate" : "Narrator volume", value);
    return true;
}

void DrawSwatchCard(const ThemeSwatchCard& card, const SwatchCardPlacement& r, const AppThemeSurface& surf, u32 clip_y0,
                    u32 clip_y1, bool active, bool hovered, bool pressed)
{
    using duetos::drivers::video::ChromeTextDraw;
    using duetos::drivers::video::ChromeTextMeasure;
    using duetos::drivers::video::FramebufferDrawRect;
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferFillRoundRect;

    if (!r.valid)
        return;

    u32 card_bg = active ? surf.sel_bg : surf.surface_recess;
    if (pressed)
        card_bg = BlendOver(card_bg, 0x00000000U, 40U);
    else if (hovered && !active)
        card_bg = BlendOver(card_bg, surf.header_fg, 32U);

    const bool full_inside =
        (r.y >= static_cast<i32>(clip_y0) && static_cast<i64>(r.y) + static_cast<i64>(r.h) <= clip_y1);

    if (!full_inside)
    {
        // Partially scrolled card: clip horizontally/vertically without bleeding over header/footer.
        ClipFillRect(static_cast<u32>(r.x), r.y, r.w, r.h, clip_y0, clip_y1, card_bg);
        if (r.w > 12U)
        {
            ClipFillRect(static_cast<u32>(r.x) + 5U, r.y + 4, r.w - 10U, 22U, clip_y0, clip_y1, card.desktop_bg);
        }
        return;
    }

    const u32 cx = static_cast<u32>(r.x);
    const u32 cy = static_cast<u32>(r.y);
    const u32 cw = r.w;
    const u32 ch = r.h;

    if (surf.aurora)
        FramebufferFillRoundRect(cx, cy, cw, ch, 6U, card_bg);
    else
        ClipFillRect(cx, static_cast<i32>(cy), cw, ch, clip_y0, clip_y1, card_bg);

    // Miniature desktop + window + taskbar preview swatch.
    if (cw > 16U)
    {
        const u32 px = cx + 5U;
        const u32 py = cy + 4U;
        const u32 pw = cw - 10U;
        const u32 ph = 22U;
        ClipFillRect(px, static_cast<i32>(py), pw, ph, clip_y0, clip_y1, card.desktop_bg);
        if (card.aurora && pw > 24U)
        {
            ClipFillRect(px + 2U, static_cast<i32>(py + 2U), 14U, 8U, clip_y0, clip_y1,
                         BlendOver(card.desktop_bg, card.accent, 96U));
            ClipFillRect(px + pw - 14U, static_cast<i32>(py + 2U), 12U, 7U, clip_y0, clip_y1,
                         BlendOver(card.desktop_bg, card.accent_peer, 80U));
        }

        const u32 win_w = (pw > 20U) ? (pw * 2U) / 3U : pw;
        const u32 win_h = 13U;
        const u32 wx = px + 6U;
        const u32 wy = py + 3U;
        ClipFillRect(wx, static_cast<i32>(wy), win_w, win_h, clip_y0, clip_y1, card.window_bg);
        ClipFillRect(wx, static_cast<i32>(wy), win_w, 4U, clip_y0, clip_y1, card.title_bar);
        FramebufferDrawRect(wx, wy, win_w, win_h, card.border, 1U);
        if (win_w > 6U)
            ClipFillRect(wx + win_w - 4U, static_cast<i32>(wy + 1U), 3U, 2U, clip_y0, clip_y1, card.accent);

        // Mini taskbar + active accent pill.
        ClipFillRect(px + 1U, static_cast<i32>(py + ph - 4U), pw - 2U, 3U, clip_y0, clip_y1, card.taskbar_bg);
        if (pw > 14U)
            ClipFillRect(px + 3U, static_cast<i32>(py + ph - 4U), 10U, 3U, clip_y0, clip_y1, card.accent);

        FramebufferDrawRect(px, py, pw, ph, card.border, 1U);
    }

    // Active checkmark ring + corner badge or subtle hover border.
    const u32 ring_rgb =
        active ? surf.header_fg : (hovered ? BlendOver(surf.surface_line, surf.header_fg, 160U) : surf.surface_line);
    if (surf.aurora)
    {
        FramebufferDrawRoundRect(cx, cy, cw, ch, 6U, ring_rgb);
        if (active && cw > 4U && ch > 4U)
            FramebufferDrawRoundRect(cx + 1U, cy + 1U, cw - 2U, ch - 2U, 5U, ring_rgb);
    }
    else
    {
        FramebufferDrawRect(cx, cy, cw, ch, ring_rgb, active ? 2U : 1U);
    }

    if (active && cw > 18U)
    {
        const u32 tick_rgb = PickContrastingInk(surf.header_fg, card_bg);
        DrawCheckmarkBadge(cx + cw - 15U, cy + 3U, 11U, surf.header_fg, tick_rgb);
    }

    const u32 label_fg = PickContrastingInk(card_bg, active ? surf.sel_fg : surf.fg);
    const ChromeTextWeight wgt = active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
    const char* label = card.label;
    if (ChromeTextMeasure(ChromeTextRole::Caption, label, wgt) + 8U <= cw)
    {
        ChromeTextDraw(ChromeTextRole::Caption, cx + 6U, cy + 29U, label, label_fg, card_bg, wgt);
    }
}

void DrawBrightnessSection(u32 x, u32 w, u32 body_y0, u32 body_y1, u32 scroll_y, const AppThemeSurface& surf)
{
    using duetos::drivers::power::BacklightSnapshot;
    using duetos::drivers::power::BacklightSnapshotRead;
    using duetos::drivers::power::BacklightStatus;
    using duetos::drivers::video::ChromeTextDraw;
    using duetos::drivers::video::ChromeTextMeasure;
    using duetos::drivers::video::ChromeTextRoleHeight;
    using duetos::drivers::video::FramebufferDrawRect;
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::FramebufferFillRoundRect;

    const BacklightSnapshot snap = BacklightSnapshotRead();
    const bool available = BacklightIsAvailable(snap.status);
    const u32 usable_w = (w > kThemeSwatchScrollBarReserve) ? (w - kThemeSwatchScrollBarReserve) : 0U;

    // Header row: live percentage readout + honest source pill.
    const i64 hdr_y_s = static_cast<i64>(body_y0) + static_cast<i64>(kBrightnessVirtualY) - static_cast<i64>(scroll_y);
    if (hdr_y_s >= static_cast<i64>(body_y0) && hdr_y_s + 14 <= static_cast<i64>(body_y1))
    {
        const u32 hdr_y = static_cast<u32>(hdr_y_s);
        char lbl[32];
        u32 o = 0U;
        AppendStr(lbl, sizeof(lbl), &o, "BRIGHTNESS: ");
        if (!available)
        {
            AppendStr(lbl, sizeof(lbl), &o, "N/A");
        }
        else if (snap.level_valid)
        {
            AppendDec(lbl, sizeof(lbl), &o, snap.level_pct);
            AppendStr(lbl, sizeof(lbl), &o, "%");
        }
        else
        {
            AppendStr(lbl, sizeof(lbl), &o, "--%");
        }
        lbl[o] = '\0';
        const u32 lbl_fg = available ? surf.header_fg : surf.fg_muted;
        ChromeTextDraw(ChromeTextRole::Body, x, hdr_y, lbl, lbl_fg, surf.bg);

        const char* pill_txt = available ? BacklightStatusName(snap.status) : "No backlight";
        const u32 lbl_w = ChromeTextMeasure(ChromeTextRole::Body, lbl);
        const u32 pill_txt_w = ChromeTextMeasure(ChromeTextRole::Caption, pill_txt);
        constexpr u32 kPillPadX = 5U;
        constexpr u32 kPillH = 13U;
        const u32 pill_w = pill_txt_w + 2U * kPillPadX;
        if (usable_w > lbl_w + 6U + pill_w)
        {
            const u32 pill_x = x + usable_w - pill_w;
            const u32 pill_bg = available ? surf.sel_bg : surf.surface_recess;
            const u32 pill_border = available ? surf.header_fg : surf.surface_line;
            const u32 pill_fg = PickContrastingInk(pill_bg, available ? surf.sel_fg : surf.fg_muted);
            if (surf.aurora)
            {
                FramebufferFillRoundRect(pill_x, hdr_y, pill_w, kPillH, 4U, pill_bg);
                FramebufferDrawRoundRect(pill_x, hdr_y, pill_w, kPillH, 4U, pill_border);
            }
            else
            {
                FramebufferFillRect(pill_x, hdr_y, pill_w, kPillH, pill_bg);
                FramebufferDrawRect(pill_x, hdr_y, pill_w, kPillH, pill_border, 1U);
            }
            const u32 pth = ChromeTextRoleHeight(ChromeTextRole::Caption);
            const u32 pty = (kPillH > pth) ? (hdr_y + (kPillH - pth) / 2U) : hdr_y;
            ChromeTextDraw(ChromeTextRole::Caption, pill_x + kPillPadX, pty, pill_txt, pill_fg, pill_bg);
        }
    }

    // Interactive control row: [-] button, clickable level bar, [+] button.
    const BrightnessControlLayout lay = ComputeBrightnessControlLayout(x, body_y0, body_y1, w, scroll_y);
    if (lay.valid)
    {
        auto draw_step_btn = [&](u32 bx, u32 bw, const char* sym, BrightnessBtn which)
        {
            const bool hovered = (g_hovered_bright_btn == which);
            const bool pressed = (g_pressed_bright_btn == which);
            u32 btn_bg = available ? surf.surface_wash : surf.surface_recess;
            if (available)
            {
                if (pressed)
                    btn_bg = BlendOver(btn_bg, 0x00000000U, 44U);
                else if (hovered)
                    btn_bg = BlendOver(btn_bg, surf.header_fg, 36U);
            }
            const u32 btn_border = (available && (hovered || pressed)) ? surf.header_fg : surf.surface_line;
            if (surf.aurora)
            {
                FramebufferFillRoundRect(bx, lay.row_y, bw, lay.btn_h, 4U, btn_bg);
                FramebufferDrawRoundRect(bx, lay.row_y, bw, lay.btn_h, 4U, btn_border);
            }
            else
            {
                FramebufferFillRect(bx, lay.row_y, bw, lay.btn_h, btn_bg);
                FramebufferDrawRect(bx, lay.row_y, bw, lay.btn_h, btn_border, 1U);
            }
            const u32 sym_fg = available ? PickContrastingInk(btn_bg, surf.fg) : surf.fg_dim;
            const u32 tw = ChromeTextMeasure(ChromeTextRole::Body, sym, ChromeTextWeight::Bold);
            const u32 th = ChromeTextRoleHeight(ChromeTextRole::Body);
            const u32 tx = (bw > tw) ? (bx + (bw - tw) / 2U) : bx;
            const u32 ty = (lay.btn_h > th) ? (lay.row_y + (lay.btn_h - th) / 2U) : lay.row_y;
            ChromeTextDraw(ChromeTextRole::Body, tx, ty, sym, sym_fg, btn_bg, ChromeTextWeight::Bold);
        };

        draw_step_btn(lay.minus_x, lay.minus_w, "-", BrightnessBtn::Minus);
        draw_step_btn(lay.plus_x, lay.plus_w, "+", BrightnessBtn::Plus);

        // Level bar track + live hardware fill (strictly empty when unavailable).
        if (surf.aurora)
            FramebufferFillRoundRect(lay.bar_x, lay.bar_y, lay.bar_w, lay.bar_h, 4U, surf.surface_recess);
        else
            FramebufferFillRect(lay.bar_x, lay.bar_y, lay.bar_w, lay.bar_h, surf.surface_recess);

        if (available && snap.level_valid && lay.bar_w > 0U)
        {
            const u32 fill_w =
                (snap.level_pct >= 100U) ? lay.bar_w : (lay.bar_w * static_cast<u32>(snap.level_pct)) / 100U;
            if (fill_w > 0U)
            {
                if (surf.aurora && fill_w >= 8U)
                    FramebufferFillRoundRect(lay.bar_x, lay.bar_y, fill_w, lay.bar_h, 4U, surf.header_fg);
                else
                    FramebufferFillRect(lay.bar_x, lay.bar_y, fill_w, lay.bar_h, surf.header_fg);
            }
        }
        const u32 bar_border =
            (available && (g_hovered_bright_bar || g_bright_bar_dragging)) ? surf.header_fg : surf.surface_line;
        if (surf.aurora)
            FramebufferDrawRoundRect(lay.bar_x, lay.bar_y, lay.bar_w, lay.bar_h, 4U, bar_border);
        else
            FramebufferDrawRect(lay.bar_x, lay.bar_y, lay.bar_w, lay.bar_h, bar_border, 1U);
    }

    // Caption hint row.
    const i64 hint_y_s =
        static_cast<i64>(body_y0) + static_cast<i64>(kBrightnessHintVirtualY) - static_cast<i64>(scroll_y);
    if (hint_y_s >= static_cast<i64>(body_y0) && hint_y_s + 12 <= static_cast<i64>(body_y1))
    {
        const char* hint = available ? "[-/+]: brightness (Ctrl+Alt+F5/F6)" : "No backlight (Ctrl+Alt+F5/F6)";
        ChromeTextDraw(ChromeTextRole::Caption, x, static_cast<u32>(hint_y_s), hint, surf.fg_muted, surf.bg);
    }
}

constexpr const char* kModeApplyLabel = "Apply selected";
constexpr const char* kModeApplyKey = "M";

// Width of the action line's shape and hit rectangle: a button as wide as its
// label and its key, or the whole row for the line of a trial.
u32 ModeActionWidth(u32 row_w)
{
    using duetos::drivers::video::ChromeTextMeasure;
    const u32 button_w = ChromeTextMeasure(ChromeTextRole::Body, kModeApplyLabel) +
                         ChromeTextMeasure(ChromeTextRole::Caption, kModeApplyKey) + 3U * kTrialTextInset;
    return (g_pending || button_w > row_w) ? row_w : button_w;
}

// What of the resolution list lies under the point: a row (kNoModeRow for
// none) or the action line. `row_w` is the width of a row from `x`.
void HitModeList(u32 x, u32 row_w, u32 body_y0, u32 body_y1, u32 scroll_y, u32 cx, u32 cy, u32* mode_out,
                 bool* action_out)
{
    *mode_out = kNoModeRow;
    *action_out = false;
    if (cy < body_y0 || cy >= body_y1 || cx < x || cx - x >= row_w)
        return;
    const u32 mode_cnt = duetos::drivers::gpu::DisplayModeCount();
    const i64 vy = static_cast<i64>(cy) - static_cast<i64>(body_y0) + static_cast<i64>(scroll_y) -
                   static_cast<i64>(kModeListVirtualY + 12U);
    if (vy < 0)
        return;
    if (vy < static_cast<i64>(mode_cnt) * 12)
        *mode_out = static_cast<u32>(vy / 12);
    else
    {
        const i64 action_vy = vy - static_cast<i64>(mode_cnt) * 12 - static_cast<i64>(kModeActionGap);
        *action_out = action_vy >= 0 && action_vy < static_cast<i64>(kModeActionH) && cx - x < ModeActionWidth(row_w);
    }
}

// The hover of a list that changed under a resting pointer, from where the
// pointer is now. Without this the line that asks "Keep it?" does not light up
// under the pointer that applied until the next mouse packet.
void RehitModeHover(u32 x, u32 row_w, u32 body_y0, u32 body_y1, u32 scroll_y)
{
    if (!g_mode_hover_stale && g_mode_hover_scroll_y == scroll_y)
        return;
    g_mode_hover_stale = false;
    g_mode_hover_scroll_y = scroll_y;
    u32 cx = 0U, cy = 0U;
    duetos::drivers::video::CursorPosition(&cx, &cy);
    if (duetos::drivers::video::WindowTopmostAt(cx, cy) == SettingsWindow())
        HitModeList(x, row_w, body_y0, body_y1, scroll_y, cx, cy, &g_hovered_mode, &g_hovered_mode_action);
}

void Draw(u32 x, u32 y, u32 w, u32 h)
{
    using duetos::drivers::video::ChromeTextDraw;
    const AppThemeSurface surf = DisplaySurface();
    const u32 bg = surf.bg;
    const u32 fg = surf.fg;
    const u32 dim = surf.fg_muted;
    if (w < 8 * 24 || h < 8 * 8)
        return;

    // Pass D chrome: anchor + paint header + footer labels.
    BindSettingsDisplayOnce();
    RebindSettingsDisplayBounds(x, y, w, h);
    Compose ctx{};
    g_settings_display.PaintAll(ctx);

    const u32 usable_hdr_w = (w > kThemeSwatchScrollBarReserve) ? (w - kThemeSwatchScrollBarReserve) : w;
    constexpr const char* kAeroJumpLabel = "Aero Studio >";
    const u32 jump_w = duetos::drivers::video::ChromeTextMeasure(ChromeTextRole::Caption, kAeroJumpLabel) + 10U;
    if (usable_hdr_w > jump_w + 80U)
    {
        const u32 jx = x + usable_hdr_w - jump_w;
        const u32 jy = y;
        const u32 jh = 13U;
        const u32 jbg = surf.sel_bg;
        const u32 jfg = PickContrastingInk(jbg, surf.sel_fg);
        if (surf.aurora)
        {
            duetos::drivers::video::FramebufferFillRoundRect(jx, jy, jump_w, jh, 4U, jbg);
            duetos::drivers::video::FramebufferDrawRoundRect(jx, jy, jump_w, jh, 4U, surf.header_fg);
        }
        else
        {
            duetos::drivers::video::FramebufferFillRect(jx, jy, jump_w, jh, jbg);
            duetos::drivers::video::FramebufferDrawRect(jx, jy, jump_w, jh, surf.header_fg, 1U);
        }
        const u32 jth = duetos::drivers::video::ChromeTextRoleHeight(ChromeTextRole::Caption);
        const u32 jty = (jh > jth) ? (jy + (jh - jth) / 2U) : jy;
        ChromeTextDraw(ChromeTextRole::Caption, jx + 5U, jty, kAeroJumpLabel, jfg, jbg);
    }

    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    DisplayBodyBounds(y, h, &body_y0, &body_y1, &view_h);
    if (view_h == 0U)
        return;

    const u32 total_h = DisplayTotalContentHeight();
    const u32 max_scroll = (total_h > view_h) ? (total_h - view_h) : 0U;
    u32 scroll_y = SettingsPanelScrollY(Panel::Display);
    if (scroll_y > max_scroll)
    {
        scroll_y = max_scroll;
        SettingsSetPanelScrollY(Panel::Display, scroll_y);
    }

    auto draw_scrolled_line = [&](u32 vy, ChromeTextRole role, u32 lx, const char* txt, u32 lfg)
    {
        const i64 sy = static_cast<i64>(body_y0) + static_cast<i64>(vy) - static_cast<i64>(scroll_y);
        if (sy >= static_cast<i64>(body_y0) && sy + 12 <= static_cast<i64>(body_y1))
            ChromeTextDraw(role, lx, static_cast<u32>(sy), txt, lfg, bg);
    };

    const auto fb = duetos::drivers::video::FramebufferGet();
    char line[80];
    u32 o = 0;
    AppendStr(line, sizeof(line), &o, "RESOLUTION: ");
    AppendDec(line, sizeof(line), &o, fb.width);
    AppendStr(line, sizeof(line), &o, " x ");
    AppendDec(line, sizeof(line), &o, fb.height);
    AppendStr(line, sizeof(line), &o, " @ ");
    AppendDec(line, sizeof(line), &o, fb.bpp);
    AppendStr(line, sizeof(line), &o, " bpp");
    line[o] = '\0';
    draw_scrolled_line(0U, ChromeTextRole::Body, x, line, fg);

    o = 0;
    AppendStr(line, sizeof(line), &o, "PITCH: ");
    AppendDec(line, sizeof(line), &o, fb.pitch);
    AppendStr(line, sizeof(line), &o, " bytes");
    line[o] = '\0';
    draw_scrolled_line(12U, ChromeTextRole::Body, x, line, dim);

    draw_scrolled_line(28U, ChromeTextRole::Body, x, "THEME PRESETS (click card to apply):", surf.header_fg);

    // Paint all 6 live-preview theme swatch cards inside the clipped body viewport.
    const u8 active_tid = static_cast<u8>(ThemeCurrentId());
    const i64 grid_origin_y = static_cast<i64>(body_y0) + static_cast<i64>(kGridVirtualY);
    for (u32 i = 0; i < kThemeSwatchCount; ++i)
    {
        const SwatchCardPlacement pl = ComputeSwatchCardRect(x, static_cast<u32>(grid_origin_y), w, i, scroll_y);
        const bool is_active = (kThemeSwatches[i].theme_id == active_tid);
        const bool is_hovered = (g_hovered_swatch == i);
        const bool is_pressed = (g_pressed_swatch == i);
        DrawSwatchCard(kThemeSwatches[i], pl, surf, body_y0, body_y1, is_active, is_hovered, is_pressed);
    }

    // Hardware-honest ACPI backlight control section.
    DrawBrightnessSection(x, w, body_y0, body_y1, scroll_y, surf);

    // Resolution selector (F-029).
    using duetos::drivers::gpu::DisplayCurrentModeIndex;
    using duetos::drivers::gpu::DisplayModeAt;
    using duetos::drivers::gpu::DisplayModeCount;
    using duetos::drivers::gpu::DisplayModesetAvailable;

    if (!g_sel_init)
    {
        const u32 ci = DisplayCurrentModeIndex();
        g_sel = (ci < DisplayModeCount()) ? ci : 0;
        g_sel_init = true;
    }

    u32 cur_vy = kModeListVirtualY;
    if (DisplayModesetAvailable())
    {
        const u32 mode_row_w = (w > kThemeSwatchScrollBarReserve) ? (w - kThemeSwatchScrollBarReserve) : w;
        RehitModeHover(x, mode_row_w, body_y0, body_y1, scroll_y);
        draw_scrolled_line(cur_vy, ChromeTextRole::Body, x, "RESOLUTION (click or ,/. + M):", surf.header_fg);
        cur_vy += 12U;
        const u32 cur_idx = DisplayCurrentModeIndex();
        for (u32 i = 0; i < DisplayModeCount(); ++i)
        {
            const auto& m = DisplayModeAt(i);
            const i64 sy_i = static_cast<i64>(body_y0) + static_cast<i64>(cur_vy) - static_cast<i64>(scroll_y);
            const bool row_vis = (sy_i >= static_cast<i64>(body_y0) && sy_i + 12 <= static_cast<i64>(body_y1));
            const bool is_sel = (i == g_sel);
            const bool is_hov = (i == g_hovered_mode);
            u32 row_bg = bg;
            if (row_vis && (is_sel || is_hov) && mode_row_w > 4U)
            {
                row_bg = is_sel ? surf.sel_bg : BlendOver(bg, surf.header_fg, 32U);
                if (surf.aurora)
                {
                    duetos::drivers::video::FramebufferFillRoundRect(x, static_cast<u32>(sy_i), mode_row_w, 12U, 3U,
                                                                     row_bg);
                }
                else
                {
                    duetos::drivers::video::FramebufferFillRect(x, static_cast<u32>(sy_i), mode_row_w, 12U, row_bg);
                }
            }
            o = 0;
            AppendStr(line, sizeof(line), &o, is_sel ? "> " : "  ");
            AppendStr(line, sizeof(line), &o, m.label);
            if (i == cur_idx)
                AppendStr(line, sizeof(line), &o, "   (current)");
            else if (is_sel)
                AppendStr(line, sizeof(line), &o, "   [click to apply]");
            line[o] = '\0';
            if (row_vis)
            {
                const u32 row_fg = is_sel ? PickContrastingInk(row_bg, surf.sel_fg) : (is_hov ? fg : dim);
                ChromeTextDraw(ChromeTextRole::Body, x + 6U, static_cast<u32>(sy_i), line, row_fg, row_bg);
            }
            cur_vy += 12U;
        }

        cur_vy += kModeActionGap;
        const i64 act_sy_i = static_cast<i64>(body_y0) + static_cast<i64>(cur_vy) - static_cast<i64>(scroll_y);
        const bool act_vis = (act_sy_i >= static_cast<i64>(body_y0) &&
                              act_sy_i + static_cast<i64>(kModeActionH) <= static_cast<i64>(body_y1));
        using duetos::drivers::video::ChromeTextCenterY;
        using duetos::drivers::video::PickReadableInk;
        // High Contrast tells nothing apart by a tint: the hover there is an
        // outline in the ink. The bitmap themes have square corners.
        const bool act_hc = ThemeCurrentId() == ThemeId::HighContrast;
        const u32 act_sy = act_vis ? static_cast<u32>(act_sy_i) : 0U;
        if (g_pending)
        {
            // Until the click guard has run out a click here does nothing
            // (g_keep_click_from_ticks): the line then says what is going on
            // instead of asking, and does not answer the pointer.
            const bool click_live = ::duetos::arch::TimerTicks() >= g_keep_click_from_ticks;
            o = 0;
            // 37 characters at most: the bitmap-font themes (High Contrast)
            // draw 8 px a character and the column holds 40, less the inset.
            AppendStr(line, sizeof(line), &o,
                      click_live ? "Keep it? Click here or press K (" : "Checking the new resolution (");
            AppendDec(line, sizeof(line), &o, RevertSecondsLeft());
            AppendStr(line, sizeof(line), &o, " s)");
            line[o] = '\0';
            if (act_vis)
            {
                using duetos::drivers::video::FaceContrastX1000;
                using duetos::drivers::video::kContrastTextMinX1000;
                // The rows' hover colour.
                const u32 band = act_hc ? bg : BlendOver(bg, surf.header_fg, 32U);
                const bool act_hov = click_live && g_hovered_mode_action;
                const u32 act_bg = act_hov ? band : bg;
                if (act_hov && surf.aurora)
                    duetos::drivers::video::FramebufferFillRoundRect(x, act_sy, mode_row_w, kModeActionH, 3U, band);
                else if (act_hov && act_hc)
                    duetos::drivers::video::FramebufferDrawRect(x, act_sy, mode_row_w, kModeActionH, fg, 1U);
                else if (act_hov)
                    duetos::drivers::video::FramebufferFillRect(x, act_sy, mode_row_w, kModeActionH, band);
                // A bar in the warning colour marks the line of the trial on
                // every theme: the text cannot always carry that colour, and
                // on Amber every line has it.
                duetos::drivers::video::FramebufferFillRect(x, act_sy, kTrialBarW, kModeActionH, surf.warn_fg);
                // The warning colour is one constant for light and one for
                // dark surfaces. The text takes it only where it reaches
                // 4.5:1 on the body and on the hover band (3.12:1 on Duet
                // Classic's grey, less on Duet Light's band), otherwise the
                // body ink: hovering never changes the colour of the text.
                const u32 ask_ink = FaceContrastX1000(surf.warn_fg, bg, band) >= kContrastTextMinX1000
                                        ? surf.warn_fg
                                        : PickReadableInk(fg, bg, band);
                // Muted while it does not ask. Where the muted ink cannot be
                // read (Amber) it is the body ink, never a stronger one.
                const u32 wait_ink =
                    FaceContrastX1000(dim, bg, bg) >= kContrastTextMinX1000 ? dim : PickReadableInk(fg, bg, bg);
                ChromeTextDraw(ChromeTextRole::Body, x + kTrialTextInset,
                               ChromeTextCenterY(ChromeTextRole::Body, act_sy, kModeActionH), line,
                               click_live ? ask_ink : wait_ink, act_bg);
            }
        }
        else if (act_vis)
        {
            // A button: ink over the body on the glass themes, the theme's
            // idle tab with its border on the bitmap ones.
            const u32 act_w = ModeActionWidth(mode_row_w);
            const u32 rest = surf.aurora ? BlendOver(bg, fg, 24U) : (act_hc ? bg : ThemeCurrent().taskbar_tab_inactive);
            const u32 lit = act_hc ? bg : BlendOver(rest, surf.header_fg, 32U);
            const u32 act_bg = g_hovered_mode_action ? lit : rest;
            if (surf.aurora)
            {
                duetos::drivers::video::FramebufferFillRoundRect(x, act_sy, act_w, kModeActionH, 6U, act_bg);
            }
            else
            {
                duetos::drivers::video::FramebufferFillRect(x, act_sy, act_w, kModeActionH, act_bg);
                duetos::drivers::video::FramebufferDrawRect(x, act_sy, act_w, kModeActionH,
                                                            act_hc ? fg : ThemeCurrent().window_border,
                                                            (act_hc && g_hovered_mode_action) ? 2U : 1U);
            }
            const u32 label_ink = PickReadableInk(fg, rest, lit);
            ChromeTextDraw(ChromeTextRole::Body, x + kTrialTextInset,
                           ChromeTextCenterY(ChromeTextRole::Body, act_sy, kModeActionH), kModeApplyLabel, label_ink,
                           act_bg);
            // Its key, as a menu shows one: muted, at the right edge, and in
            // the label's ink where the muted one cannot be read. K is
            // offered by the line of a trial, where there is something to keep.
            const u32 key_ink = duetos::drivers::video::FaceContrastX1000(dim, rest, lit) >=
                                        duetos::drivers::video::kContrastTextMinX1000
                                    ? dim
                                    : label_ink;
            const u32 key_w = duetos::drivers::video::ChromeTextMeasure(ChromeTextRole::Caption, kModeApplyKey);
            if (act_w > key_w + kTrialTextInset)
                ChromeTextDraw(ChromeTextRole::Caption, x + act_w - kTrialTextInset - key_w,
                               ChromeTextCenterY(ChromeTextRole::Caption, act_sy, kModeActionH), kModeApplyKey, key_ink,
                               act_bg);
        }
        cur_vy += kModeActionH;
        cur_vy += kModeActionGap;
    }
    else
    {
        draw_scrolled_line(cur_vy, ChromeTextRole::Caption, x, "RESOLUTION: fixed (no re-programmable backend)", dim);
        cur_vy += 14U;
    }

    o = 0;
    AppendStr(line, sizeof(line), &o, "DPMS: ");
    AppendStr(line, sizeof(line), &o, duetos::drivers::gpu::DpmsStateName(duetos::drivers::gpu::DpmsGet()));
    AppendStr(line, sizeof(line), &o, "  (B blank / W wake / Y standby / U suspend)");
    line[o] = '\0';
    draw_scrolled_line(cur_vy, ChromeTextRole::Caption, x, line, dim);
    cur_vy += 14U;

    // Connected displays, from the kernel connector topology (fed live by
    // the virtio-gpu head bridge). Read-only: secondary heads mirror the
    // primary; there is no per-head layout to edit yet.
    {
        const duetos::drivers::gpu::DisplayTopologySnapshot topo = duetos::drivers::gpu::DisplayGetTopologySnapshot();
        if (topo.registered_count != 0U)
        {
            o = 0;
            AppendStr(line, sizeof(line), &o, "DISPLAYS: ");
            AppendDec(line, sizeof(line), &o, topo.connected_count);
            AppendStr(line, sizeof(line), &o, " connected");
            if (topo.connected_count > 1U)
                AppendStr(line, sizeof(line), &o, " (mirrored)");
            line[o] = '\0';
            draw_scrolled_line(cur_vy, ChromeTextRole::Caption, x, line, dim);
            cur_vy += 14U;
            u32 ordinal = 0U;
            for (u32 i = 0U; i < duetos::drivers::gpu::kDisplayMaxConnectors; ++i)
            {
                const duetos::drivers::gpu::DisplayConnector* conn =
                    duetos::drivers::gpu::DisplayTopologyGetConnector(duetos::drivers::gpu::DisplayTopologyGlobal(), i);
                if (conn == nullptr || !conn->registered)
                    continue;
                ++ordinal;
                duetos::drivers::gpu::DisplayConnectorTiming active{};
                const bool connected = duetos::drivers::gpu::DisplayConnectorModeInfo(i, &active, nullptr);
                (void)duetos::drivers::gpu::DisplayFormatHeadLine(line, sizeof(line), ordinal, connected,
                                                                  connected && topo.primary_index == i, active.width,
                                                                  active.height, "Display", "disconnected", "primary");
                draw_scrolled_line(cur_vy, ChromeTextRole::Body, x + 8U, line, connected ? fg : dim);
                cur_vy += 12U;
            }
        }
    }

    // Scrollable Duet Aero Studio section below DPMS: 2 Aero preset cards + 4 ShellStyleConfig toggles.
    {
        using duetos::drivers::video::ChromeTextMeasure;
        using duetos::drivers::video::ChromeTextRoleHeight;
        using duetos::drivers::video::FramebufferDrawRect;
        using duetos::drivers::video::FramebufferDrawRoundRect;
        using duetos::drivers::video::FramebufferFillRoundRect;
        using duetos::drivers::video::ShellGlassMode;
        using duetos::drivers::video::ShellStyleConfig;
        using duetos::drivers::video::ShellStyleCurrent;
        using duetos::drivers::video::ShellTaskbarAlign;
        using duetos::drivers::video::ShellTilingMode;

        const u32 aero_vy = AeroStudioVirtualY();
        draw_scrolled_line(aero_vy, ChromeTextRole::Body, x, "DUET AERO STUDIO (theme + shell style):", surf.header_fg);

        for (u32 i = 0U; i < kAeroSwatchCount; ++i)
        {
            const SwatchCardPlacement pl = ComputeAeroSwatchRect(x, body_y0, w, i, scroll_y);
            const bool is_active = (kAeroSwatches[i].theme_id == active_tid);
            const bool is_hovered = (g_hovered_aero_swatch == i);
            const bool is_pressed = (g_pressed_aero_swatch == i);
            DrawSwatchCard(kAeroSwatches[i], pl, surf, body_y0, body_y1, is_active, is_hovered, is_pressed);
        }

        const ShellStyleConfig& st = ShellStyleCurrent();
        const char* glass_lbl =
            (st.glass_refraction == ShellGlassMode::Preblurred)
                ? "Glass: Preblur"
                : ((st.glass_refraction == ShellGlassMode::LiveFrosted) ? "Glass: Frosted" : "Glass: Solid");
        const char* toggle_labels[kAeroToggleCount] = {
            st.top_strip_enabled ? "Top Strip: On" : "Top Strip: Off",
            (st.taskbar_align == ShellTaskbarAlign::Centered) ? "Taskbar: Center" : "Taskbar: Left",
            (st.tiling_mode == ShellTilingMode::AutoBsp) ? "Tiling: BSP" : "Tiling: Float",
            glass_lbl,
        };
        const bool toggle_on[kAeroToggleCount] = {
            st.top_strip_enabled,
            st.taskbar_align == ShellTaskbarAlign::Centered,
            st.tiling_mode == ShellTilingMode::AutoBsp,
            st.glass_refraction != ShellGlassMode::Solid,
        };

        for (u32 i = 0U; i < kAeroToggleCount; ++i)
        {
            const SwatchCardPlacement r = ComputeAeroToggleRect(x, body_y0, w, i, scroll_y);
            if (!r.valid)
                continue;
            const bool full_inside =
                (r.y >= static_cast<i32>(body_y0) && static_cast<i64>(r.y) + static_cast<i64>(r.h) <= body_y1);
            if (!full_inside)
            {
                ClipFillRect(static_cast<u32>(r.x), r.y, r.w, r.h, body_y0, body_y1, surf.surface_recess);
                continue;
            }
            const u32 bx = static_cast<u32>(r.x);
            const u32 by = static_cast<u32>(r.y);
            const bool hov = (g_hovered_aero_toggle == i);
            const bool prs = (g_pressed_aero_toggle == i);
            u32 bbg = toggle_on[i] ? surf.sel_bg : surf.surface_recess;
            if (prs)
                bbg = BlendOver(bbg, 0x00000000U, 40U);
            else if (hov)
                bbg = BlendOver(bbg, surf.header_fg, 36U);
            const u32 bborder = (toggle_on[i] || hov) ? surf.header_fg : surf.surface_line;
            if (surf.aurora)
            {
                FramebufferFillRoundRect(bx, by, r.w, r.h, 4U, bbg);
                FramebufferDrawRoundRect(bx, by, r.w, r.h, 4U, bborder);
            }
            else
            {
                ClipFillRect(bx, static_cast<i32>(by), r.w, r.h, body_y0, body_y1, bbg);
                FramebufferDrawRect(bx, by, r.w, r.h, bborder, 1U);
            }
            const u32 bfg = PickContrastingInk(bbg, toggle_on[i] ? surf.sel_fg : surf.fg);
            const u32 th_px = ChromeTextRoleHeight(ChromeTextRole::Caption);
            const u32 ty = (r.h > th_px) ? (by + (r.h - th_px) / 2U) : by;
            if (ChromeTextMeasure(ChromeTextRole::Caption, toggle_labels[i]) + 8U <= r.w)
            {
                ChromeTextDraw(ChromeTextRole::Caption, bx + 6U, ty, toggle_labels[i], bfg, bbg,
                               toggle_on[i] ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
            }
        }
    }

    // Scrollable Language & Accessibility quick-toggle section below Aero Studio.
    {
        using duetos::drivers::input::ime::ImeMode;
        using duetos::drivers::video::ChromeTextMeasure;
        using duetos::drivers::video::ChromeTextRoleHeight;
        using duetos::drivers::video::FramebufferDrawRect;
        using duetos::drivers::video::FramebufferDrawRoundRect;
        using duetos::drivers::video::FramebufferFillRoundRect;

        const duetos::i18n::LocaleId loc = duetos::i18n::GetSessionLocale(0U);
        const bool sr_on = duetos::i18n::UiNarratorOutputEnabled();
        const ImeMode ime_mode = duetos::i18n::GlobalImeInputBridge().GetSessionImeMode(0U);
        const u32 lang_vy = LangA11yVirtualY();

        o = 0U;
        AppendStr(line, static_cast<u32>(sizeof(line)), &o,
                  duetos::i18n::LookupString(loc, duetos::i18n::MsgId::InputMethod));
        AppendStr(line, static_cast<u32>(sizeof(line)), &o, " & ");
        AppendStr(line, static_cast<u32>(sizeof(line)), &o,
                  duetos::i18n::LookupString(loc, duetos::i18n::MsgId::AccessScreenReader));
        AppendStr(line, static_cast<u32>(sizeof(line)), &o, ":");
        line[o] = '\0';
        draw_scrolled_line(lang_vy, ChromeTextRole::Body, x, line, surf.header_fg);

        char loc_btn_lbl[32];
        u32 lo = 0U;
        AppendStr(loc_btn_lbl, static_cast<u32>(sizeof(loc_btn_lbl)), &lo, "Locale: ");
        AppendStr(loc_btn_lbl, static_cast<u32>(sizeof(loc_btn_lbl)), &lo, duetos::i18n::LocaleTag(loc));
        loc_btn_lbl[lo] = '\0';

        // OSK toggle: localized label when it fits the button, else "OSK".
        const bool osk_on = duetos::drivers::video::OskIsVisible();
        char osk_btn_lbl[64];
        u32 ko = 0U;
        AppendStr(osk_btn_lbl, static_cast<u32>(sizeof(osk_btn_lbl)), &ko,
                  duetos::i18n::LookupString(loc, duetos::i18n::MsgId::AccessOnScreenKeyboard));
        AppendStr(osk_btn_lbl, static_cast<u32>(sizeof(osk_btn_lbl)), &ko, osk_on ? ": On" : ": Off");
        osk_btn_lbl[ko] = '\0';
        const SwatchCardPlacement osk_rect = ComputeLangA11yToggleRect(x, body_y0, w, kLangA11yToggleOsk, scroll_y);
        const bool osk_lbl_fits =
            osk_rect.valid && ChromeTextMeasure(ChromeTextRole::Caption, osk_btn_lbl) + 8U <= osk_rect.w;

        const char* lang_labels[kLangA11yToggleCount] = {
            loc_btn_lbl,
            sr_on ? "Reader: On" : "Reader: Off",
            osk_lbl_fits ? osk_btn_lbl : (osk_on ? "OSK: On" : "OSK: Off"),
            "Rate - (D)",
            "Rate + (F)",
            "Vol - (C)",
            "Vol + (V)",
        };
        const bool lang_on[kLangA11yToggleCount] = {
            loc != duetos::i18n::LocaleId::EnUs,
            sr_on,
            osk_on,
        };

        for (u32 i = 0U; i < kLangA11yToggleCount; ++i)
        {
            const SwatchCardPlacement r = ComputeLangA11yToggleRect(x, body_y0, w, i, scroll_y);
            if (!r.valid)
                continue;
            const bool full_inside = (r.y >= static_cast<i32>(body_y0) &&
                                      static_cast<i64>(r.y) + static_cast<i64>(r.h) <= static_cast<i64>(body_y1));
            if (!full_inside)
            {
                ClipFillRect(static_cast<u32>(r.x), r.y, r.w, r.h, body_y0, body_y1, surf.surface_recess);
                continue;
            }
            const u32 bx = static_cast<u32>(r.x);
            const u32 by = static_cast<u32>(r.y);
            const bool hov = (g_hovered_lang_a11y_toggle == i);
            const bool prs = (g_pressed_lang_a11y_toggle == i);
            u32 bbg = lang_on[i] ? surf.sel_bg : surf.surface_recess;
            if (prs)
                bbg = BlendOver(bbg, 0x00000000U, 40U);
            else if (hov)
                bbg = BlendOver(bbg, surf.header_fg, 36U);
            const u32 bborder = (lang_on[i] || hov) ? surf.header_fg : surf.surface_line;
            if (surf.aurora)
            {
                FramebufferFillRoundRect(bx, by, r.w, r.h, 4U, bbg);
                FramebufferDrawRoundRect(bx, by, r.w, r.h, 4U, bborder);
            }
            else
            {
                ClipFillRect(bx, static_cast<i32>(by), r.w, r.h, body_y0, body_y1, bbg);
                FramebufferDrawRect(bx, by, r.w, r.h, bborder, 1U);
            }
            const u32 bfg = PickContrastingInk(bbg, lang_on[i] ? surf.sel_fg : surf.fg);
            const u32 th_px = ChromeTextRoleHeight(ChromeTextRole::Caption);
            const u32 ty = (r.h > th_px) ? (by + (r.h - th_px) / 2U) : by;
            if (ChromeTextMeasure(ChromeTextRole::Caption, lang_labels[i]) + 8U <= r.w)
            {
                ChromeTextDraw(ChromeTextRole::Caption, bx + 6U, ty, lang_labels[i], bfg, bbg,
                               lang_on[i] ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
            }
        }

        const char* mode_name =
            (ime_mode == ImeMode::RomajiKana) ? "Romaji" : ((ime_mode == ImeMode::DeadKeyLatin) ? "DeadKey" : "Direct");
        o = 0U;
        AppendStr(line, static_cast<u32>(sizeof(line)), &o, "IME: ");
        AppendStr(line, static_cast<u32>(sizeof(line)), &o, mode_name);
        AppendStr(line, static_cast<u32>(sizeof(line)), &o, "  L: locale  R: reader  O: keyboard");
        line[o] = '\0';
        draw_scrolled_line(lang_vy + kLangA11yHintY, ChromeTextRole::Caption, x, line, dim);
        NarratorLabel(NarratorSetting::Rate, line, sizeof(line));
        draw_scrolled_line(lang_vy + kNarratorY, ChromeTextRole::Caption, x, line, fg);
        NarratorLabel(NarratorSetting::Volume, line, sizeof(line));
        draw_scrolled_line(lang_vy + kNarratorY + kNarratorRowH, ChromeTextRole::Caption, x, line, fg);
    }

    // Vertical scroll indicator when Display content overflows the viewport.
    if (total_h > view_h && view_h > 8U && w >= 8U)
    {
        const u32 sb_x = x + w - 3U;
        duetos::drivers::video::FramebufferFillRect(sb_x, body_y0, 3U, view_h, surf.surface_recess);
        u32 thumb_h = (view_h * view_h) / total_h;
        if (thumb_h < 12U)
            thumb_h = 12U;
        if (thumb_h > view_h)
            thumb_h = view_h;
        const u32 thumb_y = body_y0 + ((max_scroll > 0U) ? ((view_h - thumb_h) * scroll_y) / max_scroll : 0U);
        duetos::drivers::video::FramebufferFillRect(sb_x, thumb_y, 3U, thumb_h, surf.fg_dim);
    }
}

bool Mouse(u32 x, u32 y, u32 w, u32 h, u32 cx, u32 cy, bool press_edge, bool release_edge, bool left_down)
{
    using duetos::drivers::power::BacklightOpResult;
    using duetos::drivers::power::BacklightPercentFromBarX;
    using duetos::drivers::power::BacklightSetPercent;
    using duetos::drivers::power::BacklightSnapshot;
    using duetos::drivers::power::BacklightSnapshotRead;
    using duetos::drivers::power::BacklightSnapToLevel;
    using duetos::drivers::power::BacklightStatus;
    using duetos::drivers::power::BacklightStepDown;
    using duetos::drivers::power::BacklightStepUp;
    using duetos::drivers::power::kBacklightLevelUnknown;

    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    DisplayBodyBounds(y, h, &body_y0, &body_y1, &view_h);
    if (view_h == 0U || w < 8U * 24U)
    {
        g_hovered_swatch = kThemeSwatchCount;
        g_hovered_bright_btn = BrightnessBtn::None;
        g_hovered_bright_bar = false;
        g_hovered_aero_swatch = kAeroSwatchCount;
        g_hovered_aero_toggle = kAeroToggleCount;
        g_hovered_lang_a11y_toggle = kLangA11yToggleCount;
        g_hovered_mode = 0xFFFFFFFFU;
        g_hovered_mode_action = false;
        if (release_edge)
        {
            g_pressed_swatch = kThemeSwatchCount;
            g_pressed_bright_btn = BrightnessBtn::None;
            g_bright_bar_dragging = false;
            g_bright_drag_last_pct = kBacklightLevelUnknown;
            g_pressed_aero_swatch = kAeroSwatchCount;
            g_pressed_aero_toggle = kAeroToggleCount;
            g_pressed_lang_a11y_toggle = kLangA11yToggleCount;
            g_pressed_mode = kNoModeRow;
            g_pressed_mode_action = false;
        }
        return false;
    }

    const u32 usable_hdr_w = (w > kThemeSwatchScrollBarReserve) ? (w - kThemeSwatchScrollBarReserve) : w;
    constexpr const char* kAeroJumpLabel = "Aero Studio >";
    const u32 jump_w = duetos::drivers::video::ChromeTextMeasure(ChromeTextRole::Caption, kAeroJumpLabel) + 10U;
    if (press_edge && usable_hdr_w > jump_w + 80U && cy >= y && cy < y + 13U)
    {
        const u32 jx = x + usable_hdr_w - jump_w;
        if (cx >= jx && cx < jx + jump_w)
        {
            const u32 total_h = DisplayTotalContentHeight();
            const u32 max_scroll = (total_h > view_h) ? (total_h - view_h) : 0U;
            const u32 target = AeroStudioVirtualY();
            SettingsSetPanelScrollY(Panel::Display, (target < max_scroll) ? target : max_scroll);
            return true;
        }
    }

    const u32 scroll_y = SettingsPanelScrollY(Panel::Display);
    const u32 hit = SwatchCardHitTest(x, body_y0 + kGridVirtualY, w, body_y0, body_y1, scroll_y, cx, cy);
    bool changed = (g_hovered_swatch != hit);
    g_hovered_swatch = hit;

    if (press_edge && hit < kThemeSwatchCount)
    {
        g_pressed_swatch = hit;
        changed = true;
    }
    if (release_edge)
    {
        const u32 was_pressed = g_pressed_swatch;
        g_pressed_swatch = kThemeSwatchCount;
        if (was_pressed < kThemeSwatchCount && hit == was_pressed)
        {
            const ThemeSwatchCard& card = kThemeSwatches[hit];
            duetos::drivers::video::ThemeSet(static_cast<ThemeId>(card.theme_id));
            duetos::drivers::video::ThemeApplyToAll();
            duetos::drivers::video::NotifyShow(card.label);
            changed = true;
        }
    }

    // Brightness [-] / [+] buttons and clickable level bar.
    const BrightnessControlLayout lay = ComputeBrightnessControlLayout(x, body_y0, body_y1, w, scroll_y);
    BrightnessBtn hit_btn = BrightnessBtn::None;
    bool hit_bar = false;
    if (lay.valid && cy >= body_y0 && cy < body_y1)
    {
        if (cy >= lay.row_y && cy < lay.row_y + lay.btn_h)
        {
            if (cx >= lay.minus_x && cx < lay.minus_x + lay.minus_w)
                hit_btn = BrightnessBtn::Minus;
            else if (cx >= lay.plus_x && cx < lay.plus_x + lay.plus_w)
                hit_btn = BrightnessBtn::Plus;
        }
        const u32 bar_hit_y0 = (lay.bar_y > 4U) ? (lay.bar_y - 4U) : 0U;
        const u32 bar_hit_y1 = lay.bar_y + lay.bar_h + 4U;
        if (hit_btn == BrightnessBtn::None && lay.bar_w > 0U && cx >= lay.bar_x && cx < lay.bar_x + lay.bar_w &&
            cy >= bar_hit_y0 && cy < bar_hit_y1)
        {
            hit_bar = true;
        }
    }

    if (g_hovered_bright_btn != hit_btn)
    {
        g_hovered_bright_btn = hit_btn;
        changed = true;
    }
    if (g_hovered_bright_bar != hit_bar)
    {
        g_hovered_bright_bar = hit_bar;
        changed = true;
    }

    if (press_edge)
    {
        if (hit_btn != BrightnessBtn::None)
        {
            g_pressed_bright_btn = hit_btn;
            changed = true;
        }
        else if (hit_bar && lay.valid)
        {
            const BacklightSnapshot snap = BacklightSnapshotRead();
            if (BacklightIsAvailable(snap.status))
            {
                g_bright_bar_dragging = true;
                const u8 pct = BacklightPercentFromBarX(cx, lay.bar_x, lay.bar_w);
                const u8 snapped = BacklightSnapToLevel(snap.table, static_cast<i32>(pct));
                u8 applied = kBacklightLevelUnknown;
                const BacklightOpResult res = BacklightSetPercent(static_cast<i32>(snapped), &applied);
                if (res == BacklightOpResult::Ok)
                    g_bright_drag_last_pct = applied;
                ShowBrightnessToast(res, applied);
            }
            else
            {
                ShowBrightnessToast(BacklightOpResult::Unavailable, kBacklightLevelUnknown);
            }
            changed = true;
        }
    }

    if (g_bright_bar_dragging && left_down && !press_edge && lay.valid && lay.bar_w > 0U)
    {
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (BacklightIsAvailable(snap.status))
        {
            const u8 pct = BacklightPercentFromBarX(cx, lay.bar_x, lay.bar_w);
            const u8 snapped = BacklightSnapToLevel(snap.table, static_cast<i32>(pct));
            if (snapped != g_bright_drag_last_pct)
            {
                u8 applied = kBacklightLevelUnknown;
                const BacklightOpResult res = BacklightSetPercent(static_cast<i32>(snapped), &applied);
                if (res == BacklightOpResult::Ok)
                    g_bright_drag_last_pct = applied;
                changed = true;
            }
        }
        else
        {
            g_bright_bar_dragging = false;
            g_bright_drag_last_pct = kBacklightLevelUnknown;
        }
    }

    if (release_edge)
    {
        g_bright_bar_dragging = false;
        g_bright_drag_last_pct = kBacklightLevelUnknown;
        const BrightnessBtn was_btn = g_pressed_bright_btn;
        g_pressed_bright_btn = BrightnessBtn::None;
        if (was_btn != BrightnessBtn::None && hit_btn == was_btn)
        {
            u8 applied = kBacklightLevelUnknown;
            const BacklightOpResult res =
                (was_btn == BrightnessBtn::Plus) ? BacklightStepUp(&applied) : BacklightStepDown(&applied);
            ShowBrightnessToast(res, applied);
            changed = true;
        }
    }

    // Resolution mode list click & hover handling (F-029).
    u32 hit_mode = 0xFFFFFFFFU;
    bool hit_mode_action = false;
    if (ModeListShown())
        HitModeList(x, usable_hdr_w, body_y0, body_y1, scroll_y, cx, cy, &hit_mode, &hit_mode_action);
    g_mode_hover_stale = false;
    if (g_hovered_mode != hit_mode)
    {
        g_trial_frame_owed = true; // the packet composes for this at its end
        g_hovered_mode = hit_mode;
        changed = true;
    }
    if (g_hovered_mode_action != hit_mode_action)
    {
        g_trial_frame_owed = true;
        g_hovered_mode_action = hit_mode_action;
        changed = true;
    }
    if (press_edge)
    {
        g_pressed_mode = hit_mode;
        g_pressed_mode_action = hit_mode_action;
    }
    const u32 was_mode = g_pressed_mode;
    const bool was_mode_action = g_pressed_mode_action;
    if (release_edge)
    {
        g_pressed_mode = kNoModeRow;
        g_pressed_mode_action = false;
    }
    if (release_edge && ModeListShown())
    {
        if (!g_sel_init)
        {
            const u32 ci = duetos::drivers::gpu::DisplayCurrentModeIndex();
            g_sel = (ci < duetos::drivers::gpu::DisplayModeCount()) ? ci : 0U;
            g_sel_init = true;
        }
        // A click is a press and a release on the same row. A release the
        // row did not see the press for (begun on another control or
        // another window) does nothing.
        if (hit_mode < duetos::drivers::gpu::DisplayModeCount() && hit_mode == was_mode)
        {
            if (hit_mode == g_sel)
            {
                ApplySelectedResolutionMode();
            }
            else
            {
                g_sel = hit_mode;
            }
            changed = true;
        }
        else if (hit_mode_action && was_mode_action)
        {
            if (g_pending)
            {
                // Not the second half of the double click that applied it.
                if (::duetos::arch::TimerTicks() >= g_keep_click_from_ticks)
                    KeepPendingResolutionMode();
            }
            else
                ApplySelectedResolutionMode();
            changed = true;
        }
    }

    // Duet Aero Studio preset cards + ShellStyleConfig toggles (below DPMS row)
    // and Language / Accessibility quick toggles (below Aero Studio).
    u32 hit_aero_swatch = kAeroSwatchCount;
    u32 hit_aero_toggle = kAeroToggleCount;
    u32 hit_lang_a11y_toggle = kLangA11yToggleCount;
    if (cy >= body_y0 && cy < body_y1)
    {
        const i64 cxi = static_cast<i64>(cx);
        const i64 cyi = static_cast<i64>(cy);
        for (u32 i = 0U; i < kAeroSwatchCount; ++i)
        {
            const SwatchCardPlacement r = ComputeAeroSwatchRect(x, body_y0, w, i, scroll_y);
            if (r.valid && cxi >= r.x && cxi < static_cast<i64>(r.x) + static_cast<i64>(r.w) && cyi >= r.y &&
                cyi < static_cast<i64>(r.y) + static_cast<i64>(r.h))
            {
                hit_aero_swatch = i;
                break;
            }
        }
        if (hit_aero_swatch == kAeroSwatchCount)
        {
            for (u32 i = 0U; i < kAeroToggleCount; ++i)
            {
                const SwatchCardPlacement r = ComputeAeroToggleRect(x, body_y0, w, i, scroll_y);
                if (r.valid && cxi >= r.x && cxi < static_cast<i64>(r.x) + static_cast<i64>(r.w) && cyi >= r.y &&
                    cyi < static_cast<i64>(r.y) + static_cast<i64>(r.h))
                {
                    hit_aero_toggle = i;
                    break;
                }
            }
        }
        if (hit_aero_swatch == kAeroSwatchCount && hit_aero_toggle == kAeroToggleCount)
        {
            for (u32 i = 0U; i < kLangA11yToggleCount; ++i)
            {
                const SwatchCardPlacement r = ComputeLangA11yToggleRect(x, body_y0, w, i, scroll_y);
                // The painter omits the label on a partially clipped button.
                if (i >= kFirstNarratorButton &&
                    (r.y < static_cast<i32>(body_y0) || static_cast<i64>(r.y) + r.h > body_y1))
                    continue;
                if (r.valid && cxi >= r.x && cxi < static_cast<i64>(r.x) + static_cast<i64>(r.w) && cyi >= r.y &&
                    cyi < static_cast<i64>(r.y) + static_cast<i64>(r.h))
                {
                    hit_lang_a11y_toggle = i;
                    break;
                }
            }
        }
    }

    if (g_hovered_aero_swatch != hit_aero_swatch)
    {
        g_hovered_aero_swatch = hit_aero_swatch;
        changed = true;
    }
    if (g_hovered_aero_toggle != hit_aero_toggle)
    {
        g_hovered_aero_toggle = hit_aero_toggle;
        changed = true;
    }
    if (g_hovered_lang_a11y_toggle != hit_lang_a11y_toggle)
    {
        g_hovered_lang_a11y_toggle = hit_lang_a11y_toggle;
        changed = true;
    }
    if (press_edge)
    {
        if (hit_aero_swatch < kAeroSwatchCount)
        {
            g_pressed_aero_swatch = hit_aero_swatch;
            changed = true;
        }
        else if (hit_aero_toggle < kAeroToggleCount)
        {
            g_pressed_aero_toggle = hit_aero_toggle;
            changed = true;
        }
        else if (hit_lang_a11y_toggle < kLangA11yToggleCount)
        {
            g_pressed_lang_a11y_toggle = hit_lang_a11y_toggle;
            changed = true;
        }
    }
    if (release_edge)
    {
        const u32 was_aero_sw = g_pressed_aero_swatch;
        g_pressed_aero_swatch = kAeroSwatchCount;
        if (was_aero_sw < kAeroSwatchCount && hit_aero_swatch == was_aero_sw)
        {
            const ThemeSwatchCard& card = kAeroSwatches[hit_aero_swatch];
            duetos::drivers::video::ThemeSet(static_cast<ThemeId>(card.theme_id));
            duetos::drivers::video::ThemeApplyToAll();
            duetos::drivers::video::NotifyShow(card.label);
            changed = true;
        }

        const u32 was_aero_tg = g_pressed_aero_toggle;
        g_pressed_aero_toggle = kAeroToggleCount;
        if (was_aero_tg < kAeroToggleCount && hit_aero_toggle == was_aero_tg)
        {
            switch (hit_aero_toggle)
            {
            case 0U:
                duetos::drivers::video::ShellStyleToggleTopStrip();
                duetos::drivers::video::NotifyShow("Top Strip toggled");
                break;
            case 1U:
                duetos::drivers::video::ShellStyleToggleTaskbarAlign();
                duetos::drivers::video::NotifyShow("Taskbar alignment toggled");
                break;
            case 2U:
                duetos::drivers::video::DesktopToggleBspTiling();
                duetos::drivers::video::NotifyShow("Tiling mode toggled");
                break;
            case 3U:
                duetos::drivers::video::ShellStyleCycleGlassMode();
                duetos::drivers::video::NotifyShow("Glass refraction cycled");
                break;
            default:
                break;
            }
            changed = true;
        }

        const u32 was_lang_tg = g_pressed_lang_a11y_toggle;
        g_pressed_lang_a11y_toggle = kLangA11yToggleCount;
        if (was_lang_tg < kLangA11yToggleCount && hit_lang_a11y_toggle == was_lang_tg)
        {
            if (hit_lang_a11y_toggle == kLangA11yToggleLocale)
            {
                CycleSettingsDisplayLocale(true);
            }
            else if (hit_lang_a11y_toggle == kLangA11yToggleReader)
            {
                ToggleSettingsDisplayScreenReader(true);
            }
            else if (hit_lang_a11y_toggle == kLangA11yToggleOsk)
            {
                ToggleSettingsDisplayOsk(true);
            }
            else
            {
                AdjustNarrator(kNarratorKeys[hit_lang_a11y_toggle - kFirstNarratorButton]);
            }
            changed = true;
        }
    }
    return changed;
}

void Metrics(u32 /*w*/, u32 h, u32* out_total_h, u32* out_view_h)
{
    u32 body_y0 = 0, body_y1 = 0;
    DisplayBodyBounds(0U, h, &body_y0, &body_y1, out_view_h);
    *out_total_h = DisplayTotalContentHeight();
}

bool Key(char c)
{
    using duetos::drivers::gpu::DisplayCurrentModeIndex;
    using duetos::drivers::gpu::DisplayModeCount;
    using duetos::drivers::gpu::DisplayModesetAvailable;
    using duetos::drivers::gpu::DpmsSetState;
    using duetos::drivers::gpu::DpmsState;

    // Resolution selector controls (F-029). Active on any re-programmable
    // backend (virtio-gpu, VMware SVGA II or QEMU Bochs VBE).
    if (DisplayModesetAvailable())
    {
        if (!g_sel_init)
        {
            const u32 ci = DisplayCurrentModeIndex();
            g_sel = (ci < DisplayModeCount()) ? ci : 0;
            g_sel_init = true;
        }
        // ',' / '<' previous mode; '.' / '>' next mode.
        if (c == ',' || c == '<')
        {
            g_sel = (g_sel == 0) ? DisplayModeCount() - 1 : g_sel - 1;
            return true;
        }
        if (c == '.' || c == '>')
        {
            g_sel = (g_sel + 1) % DisplayModeCount();
            return true;
        }
        // 'M' applies the selected mode + arms the confirm window.
        if (c == 'm' || c == 'M')
        {
            ApplySelectedResolutionMode();
            return true;
        }
        // 'K' confirms (keep) the pending mode, disarming the revert.
        if (c == 'k' || c == 'K')
        {
            KeepPendingResolutionMode();
            return true;
        }
    }

    if (c == '[' || c == '-' || c == '_')
    {
        u8 applied = duetos::drivers::power::kBacklightLevelUnknown;
        const auto res = duetos::drivers::power::BacklightStepDown(&applied);
        ShowBrightnessToast(res, applied);
        return true;
    }
    if (c == ']' || c == '+' || c == '=')
    {
        u8 applied = duetos::drivers::power::kBacklightLevelUnknown;
        const auto res = duetos::drivers::power::BacklightStepUp(&applied);
        ShowBrightnessToast(res, applied);
        return true;
    }

    if (c == 'b' || c == 'B')
    {
        DpmsSetState(DpmsState::Off);
        duetos::drivers::video::NotifyShow("monitor sleep (DPMS Off)");
        return true;
    }
    if (c == 'w' || c == 'W')
    {
        DpmsSetState(DpmsState::On);
        duetos::drivers::video::NotifyShow("monitor wake");
        return true;
    }
    if (c == 'y' || c == 'Y')
    {
        DpmsSetState(DpmsState::Standby);
        duetos::drivers::video::NotifyShow("monitor standby");
        return true;
    }
    if (c == 'u' || c == 'U')
    {
        DpmsSetState(DpmsState::Suspend);
        duetos::drivers::video::NotifyShow("monitor suspend");
        return true;
    }
    if (c == 'l' || c == 'L')
    {
        CycleSettingsDisplayLocale(true);
        return true;
    }
    if (c == 'r' || c == 'R')
    {
        ToggleSettingsDisplayScreenReader(true);
        return true;
    }
    if (c == 'o' || c == 'O')
    {
        ToggleSettingsDisplayOsk(true);
        return true;
    }
    return AdjustNarrator(c);
}

} // namespace

void SettingsDisplayInit()
{
    SettingsRegisterPanel(Panel::Display, Draw, Key);
    SettingsRegisterPanelInput(Panel::Display, Mouse, Metrics);
}

void SettingsDisplaySelfTest()
{
    using duetos::arch::SerialWrite;
    bool ok = true;

    BindSettingsDisplayOnce();
    RebindSettingsDisplayBounds(0U, 0U, 264U, 270U);

    if (g_disp_header[0] == '\0' || g_disp_footer[0] == '\0')
        ok = false;
    if (DspHeader().text == nullptr || DspFooter().text == nullptr)
        ok = false;

    // Verify theme swatch hit-test + click switch round-trip without leaking boot theme.
    const ThemeId saved_theme = ThemeCurrentId();
    const u32 saved_scroll = SettingsPanelScrollY(Panel::Display);
    SettingsSetPanelScrollY(Panel::Display, 0U);
    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    DisplayBodyBounds(0U, 270U, &body_y0, &body_y1, &view_h);
    const SwatchCardPlacement light_card = ComputeSwatchCardRect(0U, body_y0 + kGridVirtualY, 264U, 1U, 0U);
    if (!light_card.valid || light_card.y < 0)
        ok = false;
    if (ok)
    {
        const u32 cx = static_cast<u32>(light_card.x) + light_card.w / 2U;
        const u32 cy = static_cast<u32>(light_card.y) + light_card.h / 2U;
        Mouse(0U, 0U, 264U, 270U, cx, cy, true, false, true);
        Mouse(0U, 0U, 264U, 270U, cx, cy, false, true, false);
        if (ThemeCurrentId() != ThemeId::DuetLight)
            ok = false;
    }
    // Verify Brightness control layout fits cleanly below theme swatches without overlap.
    const BrightnessControlLayout bright_lay = ComputeBrightnessControlLayout(0U, body_y0, body_y1, 264U, 0U);
    if (!bright_lay.valid || bright_lay.bar_w == 0U || bright_lay.minus_x + bright_lay.minus_w >= bright_lay.bar_x ||
        bright_lay.bar_x + bright_lay.bar_w >= bright_lay.plus_x)
        ok = false;

    // Verify Language / Accessibility section sits strictly below kAeroStudioSectionH
    // and round-trips locale cycling + screen-reader toggle without leaking boot state.
    {
        const duetos::i18n::LocaleId saved_locale = duetos::i18n::GetSessionLocale(0U);
        const bool had_session_override = duetos::i18n::HasSessionLocale(0U);
        const auto saved_ime_mode = duetos::i18n::GlobalImeInputBridge().GetSessionImeMode(0U);
        const bool saved_sr = duetos::i18n::UiNarratorOutputEnabled();
        const bool saved_sr_queue = duetos::accessibility::GlobalA11yCompositor().IsScreenReaderEnabled();
        bool created_a11y_win = false;
        const u32 a11y_win_id = EnsureSettingsA11yCheckboxRegistered(&created_a11y_win);

        if (LangA11yVirtualY() < AeroStudioVirtualY() + kAeroStudioSectionH)
            ok = false;
        const SwatchCardPlacement loc_btn = ComputeLangA11yToggleRect(0U, body_y0, 264U, kLangA11yToggleLocale, 0U);
        const SwatchCardPlacement sr_btn = ComputeLangA11yToggleRect(0U, body_y0, 264U, kLangA11yToggleReader, 0U);
        if (!loc_btn.valid || !sr_btn.valid || loc_btn.x + static_cast<i32>(loc_btn.w) >= sr_btn.x)
            ok = false;

        // At maximum scroll all four step buttons must respond to a click,
        // but not to a bare release. Restore the user's exact percentages.
        {
            using namespace duetos::accessibility::speech;
            const u32 saved_rate = SpeechRate();
            const u32 saved_volume = SpeechVolume();
            const u32 total_h = DisplayTotalContentHeight();
            const u32 scroll = total_h > view_h ? total_h - view_h : 0U;
            SettingsSetPanelScrollY(Panel::Display, scroll);
            SpeechSetRate(100U);
            SpeechSetVolume(50U);
            constexpr u32 rates[kNarratorButtonCount] = {90U, 100U, 100U, 100U};
            constexpr u32 volumes[kNarratorButtonCount] = {50U, 50U, 40U, 50U};
            for (u32 i = 0U; i < kNarratorButtonCount; ++i)
            {
                const auto r = ComputeLangA11yToggleRect(0U, body_y0, 264U, kFirstNarratorButton + i, scroll);
                if (!r.valid || r.y < static_cast<i32>(body_y0) || static_cast<i64>(r.y) + r.h > body_y1)
                {
                    ok = false;
                    break;
                }
                const u32 cx = static_cast<u32>(r.x) + r.w / 2U;
                const u32 cy = static_cast<u32>(r.y) + r.h / 2U;
                Mouse(0U, 0U, 264U, 270U, cx, cy, true, false, true);
                Mouse(0U, 0U, 264U, 270U, cx, cy, false, true, false);
                Mouse(0U, 0U, 264U, 270U, cx, cy, false, true, false);
                if (SpeechRate() != rates[i] || SpeechVolume() != volumes[i])
                    ok = false;
            }
            SpeechSetRate(saved_rate);
            SpeechSetVolume(saved_volume);
            SettingsSetPanelScrollY(Panel::Display, 0U);
            duetos::drivers::video::NotifyShow(nullptr);
        }

        // On-screen keyboard reachability. Every entry point a user has
        // besides Ctrl+Alt+O must flip the OSK: the clickable Settings
        // toggle (driven through the real mouse handler at a scroll offset
        // that puts the button inside the 264x270 body), the O key, and
        // menu action kMenuActionToggleOsk through the real dispatcher.
        // The a11y CheckBox must follow. Leaves the OSK as it found it.
        {
            using duetos::accessibility::kA11yStateChecked;
            using duetos::accessibility::kInvalidNodeId;
            using duetos::drivers::video::OskIsVisible;
            auto& a11y = duetos::accessibility::GlobalA11yCompositor();
            const bool osk_was = OskIsVisible();
            bool osk_ok = true;

            u32 total_h = 0, metrics_view_h = 0;
            Metrics(264U, 270U, &total_h, &metrics_view_h);
            const u32 osk_scroll = (total_h > view_h) ? (total_h - view_h) : 0U;
            SettingsSetPanelScrollY(Panel::Display, osk_scroll);
            const SwatchCardPlacement osk_btn =
                ComputeLangA11yToggleRect(0U, body_y0, 264U, kLangA11yToggleOsk, osk_scroll);
            const SwatchCardPlacement osk_btn0 = ComputeLangA11yToggleRect(0U, body_y0, 264U, kLangA11yToggleOsk, 0U);
            if (!osk_btn.valid || !osk_btn0.valid || osk_btn.y < static_cast<i32>(body_y0) ||
                static_cast<i64>(osk_btn.y) + static_cast<i64>(osk_btn.h) > static_cast<i64>(body_y1) ||
                osk_btn0.y < sr_btn.y + static_cast<i32>(sr_btn.h))
            {
                osk_ok = false;
            }
            else
            {
                const u32 ocx = static_cast<u32>(osk_btn.x) + osk_btn.w / 2U;
                const u32 ocy = static_cast<u32>(osk_btn.y) + osk_btn.h / 2U;
                Mouse(0U, 0U, 264U, 270U, ocx, ocy, true, false, true);
                Mouse(0U, 0U, 264U, 270U, ocx, ocy, false, true, false);
                if (OskIsVisible() == osk_was)
                    osk_ok = false;
                duetos::accessibility::A11yNode osk_node{};
                const u32 osk_node_id = a11y.ResolveNode(a11y_win_id, kSettingsOskWidgetId);
                if (osk_node_id == kInvalidNodeId || !duetos::accessibility::GetNode(osk_node_id, &osk_node) ||
                    ((osk_node.states & kA11yStateChecked) != 0U) != OskIsVisible())
                    osk_ok = false;
            }
            SettingsSetPanelScrollY(Panel::Display, 0U);

            if (!Key('o') || OskIsVisible() != osk_was)
                osk_ok = false;

            duetos::core::DispatchMenuAction(duetos::core::kMenuActionToggleOsk, 0U, 0U);
            if (OskIsVisible() == osk_was)
                osk_ok = false;
            duetos::core::DispatchMenuAction(duetos::core::kMenuActionToggleOsk, 0U, 0U);
            if (OskIsVisible() != osk_was)
                osk_ok = false;

            if (OskIsVisible() != osk_was)
                (void)duetos::drivers::video::OskToggleWithNotice(false);
            duetos::drivers::video::NotifyShow(nullptr);
            if (!osk_ok)
            {
                ok = false;
                SerialWrite("[settings-display-selftest] osk reachability leg FAILED\n");
            }
        }

        if (ok)
        {
            CycleSettingsDisplayLocale(false);
            if (duetos::i18n::GetSessionLocale(0U) == saved_locale)
                ok = false;
            ToggleSettingsDisplayScreenReader(false);
            if (duetos::i18n::UiNarratorOutputEnabled() == saved_sr)
                ok = false;
            // Turning it on must publish a caption: the toggle's own
            // announcement is the first thing a screen-reader user gets.
            if (!saved_sr)
            {
                char cap_text[duetos::accessibility::kUtteranceTextCap] = {};
                if (!duetos::i18n::UiGetNarrationCaption(cap_text, sizeof(cap_text)))
                {
                    ok = false;
                    SerialWrite("[settings-display-selftest] narrator caption leg FAILED\n");
                }
            }
        }

        // Restore saved locale, IME mode, screen reader toggle, and temporary a11y window.
        (void)duetos::accessibility::GlobalA11yCompositor().SyncScreenReaderToggle(
            a11y_win_id, kSettingsScreenReaderWidgetId, saved_sr_queue);
        duetos::i18n::UiSetNarratorOutputEnabled(saved_sr);
        (void)duetos::accessibility::GlobalA11yCompositor().SetWidgetStates(
            a11y_win_id, kSettingsScreenReaderWidgetId,
            saved_sr ? duetos::accessibility::kA11yStateChecked : duetos::accessibility::kA11yStateNone);
        if (had_session_override)
        {
            (void)duetos::i18n::SetSessionLocale(0U, saved_locale);
        }
        else
        {
            (void)duetos::i18n::ClearSessionLocale(0U);
        }
        (void)duetos::i18n::GlobalImeInputBridge().SetSessionImeMode(0U, saved_ime_mode);
        if (created_a11y_win)
        {
            (void)duetos::accessibility::GlobalA11yCompositor().CloseWindow(a11y_win_id);
        }
        (void)duetos::i18n::UiDrainNarrationsToCue(false);
        RefreshLocalizedChromeLabels();
    }

    // Resolution rows act on a click, not on a bare release: a release that
    // no press on the row preceded (a click that began on another window, a
    // brightness drag let go over the list) must not select a mode, and a
    // second one must not apply it. No leg here releases twice on one row,
    // so the self-test never switches the display mode.
    {
        g_selftest_mode_rows = true;
        const u32 saved_sel = g_sel;
        const bool saved_sel_init = g_sel_init;
        const u32 mode_cnt = duetos::drivers::gpu::DisplayModeCount();
        const u32 base_row = 0U;
        const u32 row_a = 1U % mode_cnt;
        const u32 row_b = 2U % mode_cnt;
        SettingsSetPanelScrollY(Panel::Display, kModeListVirtualY);
        const auto row_y = [&](u32 row) { return body_y0 + 12U + row * 12U + 6U; };
        const u32 row_x = 40U;

        g_sel_init = true;
        g_sel = base_row;
        (void)Mouse(0U, 0U, 264U, 270U, row_x, row_y(row_a), false, true, false);
        if (g_sel != base_row)
        {
            ok = false;
            SerialWrite("[settings-display-selftest] release without a press selected a mode row\n");
        }

        g_sel = base_row;
        (void)Mouse(0U, 0U, 264U, 270U, row_x, row_y(row_a), true, false, true);
        (void)Mouse(0U, 0U, 264U, 270U, row_x, row_y(row_b), false, true, false);
        if (g_sel != base_row)
        {
            ok = false;
            SerialWrite("[settings-display-selftest] press on one row, release on another selected a mode\n");
        }

        g_sel = base_row;
        (void)Mouse(0U, 0U, 264U, 270U, row_x, row_y(row_b), true, false, true);
        (void)Mouse(0U, 0U, 264U, 270U, row_x, row_y(row_b), false, true, false);
        if (g_sel != row_b)
        {
            ok = false;
            SerialWrite("[settings-display-selftest] click on a mode row did not select it\n");
        }

        // Keep is what saves a resolution for the next boot. The real click
        // on the action line, with a confirm pending: before it an applied
        // but unconfirmed mode is not reported as saved; after it the live
        // mode replaces the older saved one (and with no listed live mode,
        // as on a boot without a framebuffer, the older one is cleared).
        {
            const SavedDisplayMode saved_state = g_saved;
            const bool saved_pending = g_pending;
            u32 kept_w = 0U;
            u32 kept_h = 0U;
            g_saved = SavedDisplayMode{};
            g_pending = true;
            if (SettingsDisplaySavedMode(&kept_w, &kept_h))
            {
                ok = false;
                SerialWrite("[settings-display-selftest] an unconfirmed mode is reported as saved\n");
            }

            const auto live = duetos::drivers::video::FramebufferGet();
            const bool live_is_800 = (live.width == 800U && live.height == 600U);
            SavedModeKeep(g_saved, live_is_800 ? 1024U : 800U, live_is_800 ? 768U : 600U); // an older choice
            const u32 action_y = body_y0 + (1U + mode_cnt) * 12U + kModeActionGap + kModeActionH / 2U;
            // First as the second half of a double click on Apply: the line
            // already reads "Keep it?", and the click must not keep.
            const u64 saved_keep_from = g_keep_click_from_ticks;
            g_keep_click_from_ticks = ~0ULL;
            (void)Mouse(0U, 0U, 264U, 270U, row_x, action_y, true, false, true);
            (void)Mouse(0U, 0U, 264U, 270U, row_x, action_y, false, true, false);
            if (!g_pending)
            {
                ok = false;
                SerialWrite("[settings-display-selftest] a click right after Apply kept the mode\n");
                g_pending = true;
            }
            // Then a click the user had time to mean.
            g_keep_click_from_ticks = 0;
            (void)Mouse(0U, 0U, 264U, 270U, row_x, action_y, true, false, true);
            (void)Mouse(0U, 0U, 264U, 270U, row_x, action_y, false, true, false);
            const bool want_saved = SavedModeIsListed(live.width, live.height);
            const bool got_saved = SettingsDisplaySavedMode(&kept_w, &kept_h);
            if (g_pending || got_saved != want_saved || (got_saved && (kept_w != live.width || kept_h != live.height)))
            {
                ok = false;
                SerialWrite("[settings-display-selftest] the Keep click did not save the live mode\n");
            }
            g_saved = saved_state;
            g_pending = saved_pending;
            g_keep_click_from_ticks = saved_keep_from;
            SerialWrite("[settings-display-selftest] keep-saves-mode leg ran\n");
        }

        g_sel = saved_sel;
        g_sel_init = saved_sel_init;
        g_hovered_mode = 0xFFFFFFFFU;
        g_hovered_mode_action = false;
        g_pressed_mode = kNoModeRow;
        g_pressed_mode_action = false;
        g_trial_frame_owed = false;
        g_selftest_mode_rows = false;
        SerialWrite("[settings-display-selftest] mode-row click legs ran\n");
    }

    g_hovered_swatch = kThemeSwatchCount;
    g_pressed_swatch = kThemeSwatchCount;
    g_hovered_bright_btn = BrightnessBtn::None;
    g_pressed_bright_btn = BrightnessBtn::None;
    g_hovered_bright_bar = false;
    g_bright_bar_dragging = false;
    g_bright_drag_last_pct = duetos::drivers::power::kBacklightLevelUnknown;
    g_hovered_aero_swatch = kAeroSwatchCount;
    g_pressed_aero_swatch = kAeroSwatchCount;
    g_hovered_aero_toggle = kAeroToggleCount;
    g_pressed_aero_toggle = kAeroToggleCount;
    g_hovered_lang_a11y_toggle = kLangA11yToggleCount;
    g_pressed_lang_a11y_toggle = kLangA11yToggleCount;
    SettingsSetPanelScrollY(Panel::Display, saved_scroll);
    duetos::drivers::video::ThemeSet(saved_theme);
    duetos::drivers::video::ThemeApplyToAll();

    g_settings_display_self_test_passed = ok;
    SerialWrite(ok ? "[settings-display-selftest] PASS\n" : "[settings-display-selftest] FAIL\n");
}

bool SettingsDisplaySelfTestPassed()
{
    return g_settings_display_self_test_passed;
}

bool SettingsDisplayRevertTick()
{
    // The resolution owed after boot, then the trial's return (which the
    // win-timer task normally got to first).
    const bool restored = RestoreSavedModeTick();
    const bool returned = SettingsDisplayTrialTick();
    return restored || returned;
}

bool SettingsDisplayTrialTick()
{
    if (!g_pending)
        return false;
    if (::duetos::arch::TimerTicks() < g_revert_deadline_ticks)
        return false;
    // Confirm window lapsed without a Keep — revert to the previous
    // geometry. The caller guarantees we're OUTSIDE a compose pass +
    // hold the compositor lock, so the FB rebind + compose-buffer
    // drop inside DisplaySetMode are safe.
    g_pending = false;
    using duetos::drivers::gpu::DisplaySetModeResult;
    bool frame_lost = false;
    const DisplaySetModeResult revert_res =
        duetos::drivers::video::DesktopSetResolution(g_prev_w, g_prev_h, &frame_lost);
    // The relayout gave the windows back and ended the hold. If the switch
    // did not get there, the trial layout is what stays on screen.
    duetos::drivers::video::DesktopLayoutHoldDrop();
    if (revert_res == DisplaySetModeResult::kApplied || revert_res == DisplaySetModeResult::kAppliedDegradedMirrors)
    {
        g_sel = duetos::drivers::gpu::DisplayCurrentModeIndex();
        if (g_sel >= duetos::drivers::gpu::DisplayModeCount())
            g_sel = 0;
        // As in Apply: the windows moved under the pointer.
        g_hovered_mode = 0xFFFFFFFFU;
        g_hovered_mode_action = false;
        g_mode_hover_stale = true;
        // The only thing that says why the screen jumped back, for someone
        // who looked away: a warning, and for longer than the default.
        duetos::drivers::video::NotifyShowKindFor("Resolution not confirmed. The earlier one is back.",
                                                  duetos::drivers::video::NotifyKind::Warning,
                                                  3U * duetos::drivers::video::kNotifyDefaultTtlTicks);
    }
    else
    {
        // The unconfirmed mode is still on screen. Say so: the user must
        // know the timer is no longer going to undo it.
        duetos::drivers::video::NotifyShowKindFor("Could not go back to the earlier resolution.",
                                                  duetos::drivers::video::NotifyKind::Warning,
                                                  3U * duetos::drivers::video::kNotifyDefaultTtlTicks);
        KLOG_WARN("settings/display", "resolution revert failed; unconfirmed mode stays live");
    }
    return frame_lost;
}

bool SettingsDisplayTrialFrameDue()
{
    const bool owed = g_trial_frame_owed;
    g_trial_frame_owed = false;
    if (!g_pending)
    {
        g_trial_frame_seconds = ~0ULL;
        return owed;
    }
    // What the keep line shows: the seconds, and a statement until the
    // click guard has run out, the prompt after it.
    const u64 seconds = RevertSecondsLeft();
    const bool click_live = ::duetos::arch::TimerTicks() >= g_keep_click_from_ticks;
    if (seconds == g_trial_frame_seconds && click_live == g_trial_frame_click_live)
        return owed;
    g_trial_frame_seconds = seconds;
    g_trial_frame_click_live = click_live;
    return true;
}

u64 SettingsDisplayTrialNextDue()
{
    if (g_trial_frame_owed)
        return 0;
    if (!g_pending)
        return duetos::drivers::video::kUiNoDeadline;
    // Worked out from what the keep line read when a frame was last asked
    // for, not from the clock: a compose can run past the next second, and
    // that frame is then due at once instead of skipped.
    if (g_trial_frame_seconds > kRevertSeconds)
        return 0; // not asked for this trial yet
    const u64 left_after = g_trial_frame_seconds == 0 ? 0 : g_trial_frame_seconds - 1;
    u64 due = g_revert_deadline_ticks - left_after * ::duetos::arch::kTickFrequencyHz;
    if (!g_trial_frame_click_live)
        due = duetos::drivers::video::UiEarlier(due, g_keep_click_from_ticks);
    return due;
}

bool SettingsDisplayKeepTrial()
{
    if (!g_pending)
        return false;
    KeepPendingResolutionMode();
    return true;
}

bool SettingsDisplaySavedMode(duetos::u32* width, duetos::u32* height)
{
    return SavedModeGet(g_saved, width, height);
}

void SettingsDisplayLoadSavedMode(duetos::u32 width, duetos::u32 height)
{
    // Only a mode the list offers: a hand-edited or damaged value is
    // dropped (and so leaves SESSION.CFG at the next save).
    (void)SavedModeLoad(g_saved, width, height);
}

bool SettingsDisplaySavedModeRestorePending()
{
    return SavedModeRestorePending(g_saved);
}

void SettingsDisplaySavedModeSnapshot(SavedDisplayMode* out)
{
    if (out != nullptr)
        *out = g_saved;
}

void SettingsDisplaySavedModePut(const SavedDisplayMode& state)
{
    g_saved = state;
}

} // namespace duetos::apps::settings
