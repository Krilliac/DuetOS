#pragma once

#include "accessibility/speech_output.h"
#include "apps/files_filter.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/contrast.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * DuetOS Settings — v0.
 *
 * A unified panel that aggregates the surfaces a user already
 * controls via Ctrl+Alt chord shortcuts:
 *
 *   - Theme cycle / direct picker
 *   - Active-window opacity (only meaningful when another window
 *     is active; the Settings window itself stays opaque)
 *   - Wall-clock readout (RTC, repainted once a second)
 *   - About / build banner
 *
 * The Ctrl+Alt chords still work — the Settings window is just a
 * second-class entry path so a fresh user can find these surfaces
 * without reading the Help text. Mutations all go through the
 * existing Theme* / WindowSetOpacity APIs; the app stores no
 * authoritative state of its own.
 *
 * Layout: a left column of 6 buttons spans the panel:
 *
 *     [ THEME PREV ]
 *     [ THEME NEXT ]
 *     [ OPACITY -  ]
 *     [ OPACITY +  ]
 *     [ HIGH CTRST ]
 *     [ DEFAULT    ]
 *
 * Right of the buttons, a stacked text readout shows: current
 * theme name, current active-window opacity, the wall clock, and
 * the boot version banner. The clock readout uses RtcRead on
 * every paint. Nothing composes the desktop once a second by
 * itself: SettingsInit asks for a 1 s repaint with
 * WindowSetRepaintPeriod.
 *
 * Input routes:
 *   - Mouse clicks — `SettingsOnWidgetEvent(id)` is called by the
 *     mouse-reader thread when WidgetRouteMouse hits a button in
 *     this app's ID range.
 *   - Keyboard — `SettingsFeedChar(c)` is called by the kbd-reader
 *     thread when the active window is the Settings window.
 *     Accepts 't' / 'T' (cycle theme), 'h' / 'H' (high contrast),
 *     '-' / '+' (opacity step), '0' (reset opacity to opaque).
 *
 * Context: kernel. Both entry points assume the caller holds the
 * compositor lock — same discipline as Calculator + Notes.
 */

namespace duetos::apps::settings
{

/// Widget-ID base. Buttons carry `kIdBase + index` where index ∈
/// [0, kIdCount). Picked at the next free 0x1000 slot above the
/// Calculator (which owns 0x1000..0x100F).
inline constexpr u32 kIdBase = 0x2000;
inline constexpr u32 kIdCount = 11;

/// Install Settings state on `handle`. Registers the buttons and
/// the content-draw callback; reads initial state lazily via the
/// Theme* / WindowGetOpacity APIs on every paint.
void SettingsInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the Settings window, or `kWindowInvalid` until Init.
/// The keyboard router uses this to decide when a key goes to
/// Settings vs. the shell.
duetos::drivers::video::WindowHandle SettingsWindow();

/// Mouse-click handler. `id` is a widget ID returned by
/// `WidgetRouteMouse`; if it's outside the Settings range this is
/// a no-op. Returns true iff the ID was claimed.
bool SettingsOnWidgetEvent(u32 id);

/// Keyboard handler. Accepts the characters documented above.
/// Returns true iff the char was consumed.
bool SettingsFeedChar(char c);

/// Boot-time self-test: walks the action dispatch table for every
/// button id, asserts each action returned a stable side effect,
/// and verifies the theme cycle round-trips through the Settings
/// path. Prints one PASS/FAIL line to COM1.
void SettingsSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// SettingsSelfTest() invocation ran every check (including the
/// synthetic tab-strip widget click) without error.
bool SettingsSelfTestPassed();

/// Mouse-event entry point for the Pass D tab strip + footer label.
/// Called from the boot-time mouse-reader thread on every motion
/// packet. Detects left-button press / release edges internally and
/// dispatches MouseMove / MouseDown / MouseUp into the WidgetGroup
/// so AppButton hover state tracks the cursor on tactility themes.
/// No-op before SettingsInit has wired a window.
void SettingsMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Sub-panel identifier. The Settings window's main DrawFn
/// dispatches to a sub-panel renderer; each sub-panel owns
/// its own draw + key handler. Number-key shortcuts (0..5)
/// switch panels.
enum class Panel : u8
{
    General = 0,  // existing theme / opacity / clock content
    Display = 1,  // resolution + brightness (DPMS) + theme
    Sound = 2,    // PC speaker test + future HDA volume
    Keyboard = 3, // PS/2 typematic rate + delay (session-persistent)
    Mouse = 4,    // PS/2 mouse sensitivity + double-click timing
    DateTime = 5, // RTC + timezone
    kCount,
};

/// Read the active sub-panel.
Panel SettingsActivePanel();

/// Switch sub-panel. The next compose paints the new content;
/// no immediate redraw — the caller's compose or the window's 1 s
/// repaint shows it.
void SettingsSetActivePanel(Panel p);

/// Per-panel draw callback. Receives the sub-panel content
/// rectangle (excluding the side rail of buttons + the panel
/// switcher header). Each panel may freely use the rect.
using PanelDrawFn = void (*)(duetos::u32 x, duetos::u32 y, duetos::u32 w, duetos::u32 h);

/// Per-panel keyboard handler. `c` is the printable char
/// (already stripped of the panel-switching number keys).
/// Returns true iff the panel consumed the key.
using PanelKeyFn = bool (*)(char c);

/// Per-panel mouse handler. Receives cursor coordinates in framebuffer
/// space along with the sub-panel viewport rect `(x, y, w, h)` and the
/// edge-detected left-button transition flags. Returns true iff the panel
/// mutated state or hover selection.
using PanelMouseFn = bool (*)(duetos::u32 x, duetos::u32 y, duetos::u32 w, duetos::u32 h, duetos::u32 cx,
                              duetos::u32 cy, bool press_edge, bool release_edge, bool left_down);

/// Optional query reporting the active panel's scrollable virtual content
/// height (`total_h`) and current viewport body height (`view_h`).
using PanelContentMetricsFn = void (*)(duetos::u32 w, duetos::u32 h, duetos::u32* out_total_h, duetos::u32* out_view_h);

/// Register a sub-panel's draw + key handlers. Late binding so
/// each panel's source file can install itself in a static
/// initialiser without making this header depend on every
/// panel's internals. Passing nullptr clears the slot.
void SettingsRegisterPanel(Panel p, PanelDrawFn draw, PanelKeyFn key);

/// Attach mouse, content-metrics, and vertical scroll-offset accessors
/// to a sub-panel registered with `SettingsRegisterPanel`.
void SettingsRegisterPanelInput(Panel p, PanelMouseFn mouse, PanelContentMetricsFn metrics);

/// Read / reset the active sub-panel's smooth scroll offset in pixels.
duetos::u32 SettingsPanelScrollY(Panel p);
void SettingsSetPanelScrollY(Panel p, duetos::u32 scroll_y);

/// Smooth mouse-wheel handler wired into `WindowSetWheelHandler`.
void SettingsOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Per-panel install hooks. Each settings_<panel>.cpp exposes
/// one of these and SettingsInit calls them all to register.
void SettingsDisplayInit();
void SettingsSoundInit();
void SettingsKeyboardInit();
void SettingsMouseInit();
void SettingsDateTimeInit();

// Display's buttons and shortcuts use the same ten-point steps. Let the
// speech engine clamp the bounds, guarding the unsigned subtraction first.
enum class NarratorSetting : u8
{
    None,
    Rate,
    Volume,
};

inline NarratorSetting StepNarrator(char c)
{
    using namespace duetos::accessibility::speech;
    constexpr u32 step = 10U;
    if (c == 'd' || c == 'D' || c == 'f' || c == 'F')
    {
        const u32 rate = SpeechRate();
        SpeechSetRate((c == 'f' || c == 'F') ? rate + step : rate - step);
        return NarratorSetting::Rate;
    }
    if (c == 'c' || c == 'C' || c == 'v' || c == 'V')
    {
        const u32 volume = SpeechVolume();
        SpeechSetVolume((c == 'v' || c == 'V') ? volume + step : (volume >= step ? volume - step : 0U));
        return NarratorSetting::Volume;
    }
    return NarratorSetting::None;
}

/// Pass D per-sub-panel self-tests. Each verifies the panel's
/// AppLabel / AppButton chrome binds + paints without crash and
/// emits a `[settings-<panel>-selftest] PASS/FAIL` sentinel that
/// the boot-log analyzer can grep for. Aggregated by the Pass D
/// umbrella sentinel in boot_bringup.cpp.
void SettingsDateTimeSelfTest();
bool SettingsDateTimeSelfTestPassed();
void SettingsDisplaySelfTest();
bool SettingsDisplaySelfTestPassed();

/// Drive the Display panel's timed resolution changes (F-029):
///   - a change awaiting confirmation whose 10 s window lapsed without a
///     Keep is reverted to the previous mode;
///   - after boot, the resolution the last session kept
///     (`SettingsDisplayLoadSavedMode`) is applied once, when the desktop
///     owns the screen and a runtime-modeset backend is available.
/// MUST be called OUTSIDE a compose pass (it re-binds the framebuffer +
/// drops the compose shadow), under the compositor lock — the UiTickerTask
/// calls it after CompositorLock and before DesktopCompose. Windows are
/// re-laid out here. Returns true iff the screen lost its picture (a new
/// geometry, or a refused switch that was rolled back): the caller must then
/// repaint whatever owns the screen (desktop, login panel, console).
bool SettingsDisplayRevertTick();

/// Only the first half of `SettingsDisplayRevertTick`: the return of a
/// resolution that was applied and not confirmed within its 10 s. One load
/// and a compare when nothing is pending. Same contract (CompositorLock,
/// outside a compose pass, true iff the screen lost its picture and the
/// caller must repaint). The win-timer task calls it on every pass and wakes for
/// the deadline (`SettingsDisplayTrialNextDue`), because the UI ticker
/// reaches the display only after its disk work (log flush, session save,
/// drive walk) and a stalled disk must not keep a mode on screen that the
/// user may be unable to read.
bool SettingsDisplayTrialTick();

/// True when Settings > Display wants a frame nothing else would give it;
/// asking takes the request. Once after Settings changed the resolution
/// (the new surface is black), and while a resolution is on trial each time
/// its keep line would read differently: a whole second less, or the click
/// guard ran out and the statement turns into the prompt. Also when the
/// pointer went to another row of the list or onto or off its action line: a
/// mouse packet composes only for hovers the reader knows of. Two loads when
/// nothing is pending. Caller holds CompositorLock, is outside a compose
/// pass, and composes the desktop if the desktop owns the screen. The
/// win-timer task asks on every pass; the mouse reader asks at the end of a
/// packet that composed nothing, so a click on Apply paints at once.
bool SettingsDisplayTrialFrameDue();

/// Tick (`arch::TimerTicks`) at which one of the two calls above has
/// something to do next: the next whole second of the countdown, the end of
/// the click guard or the return; 0 when a frame is owed now, and
/// `drivers::video::kUiNoDeadline` when no resolution is on trial. The
/// win-timer task sleeps until then. Apply arms it and wakes the task. Caller
/// holds CompositorLock.
duetos::u64 SettingsDisplayTrialNextDue();

/// Keep the resolution that is on trial, as the K key on the Display panel
/// does. False, and nothing done, when none is. `SettingsFeedChar` calls it
/// for K on every panel: the trial and its 10 s do not stop when the user
/// steps to another panel, and the toast said "Press K to keep it". Caller
/// holds CompositorLock.
bool SettingsDisplayKeepTrial();

/// The resolution the user confirmed with Keep (or that the session file
/// carried in), for SessionRestoreSave's `display.mode=WxH` line. False
/// when there is none; a mode that was applied but not confirmed is never
/// reported.
bool SettingsDisplaySavedMode(duetos::u32* width, duetos::u32* height);

/// SessionRestoreApply read `display.mode=WxH`. A mode the mode list does
/// not offer is ignored (and so drops out of the file at the next save).
/// Otherwise it is remembered and SettingsDisplayRevertTick applies it; a
/// mode that then fails to apply is forgotten, so it cannot fail on every
/// boot.
void SettingsDisplayLoadSavedMode(duetos::u32 width, duetos::u32 height);

/// True from the moment SESSION.CFG handed over a saved mode until the
/// ui-ticker applied it or gave up for this boot (console owns the screen:
/// still pending). While it is true the windows are laid out for the boot
/// geometry, not for the saved one: session restore holds the saved window
/// rectangles back and does not write the clamped ones over them.
/// Changes under CompositorLock; a caller without it gets a value that may
/// be one tick old.
bool SettingsDisplaySavedModeRestorePending();

/// Self-test support (core/session_restore.cpp): copy the saved-mode state
/// out and put a copy back, so a test that loads a synthetic
/// `display.mode=` can leave the user's state as it found it. Caller holds
/// CompositorLock, which is what keeps the ui-ticker from acting on the
/// synthetic value in between.
struct SavedDisplayMode; // apps/settings_saved_mode.h
void SettingsDisplaySavedModeSnapshot(SavedDisplayMode* out);
void SettingsDisplaySavedModePut(const SavedDisplayMode& state);
void SettingsKeyboardSelfTest();
bool SettingsKeyboardSelfTestPassed();
void SettingsMouseSelfTest();
bool SettingsMouseSelfTestPassed();
void SettingsSoundSelfTest();
bool SettingsSoundSelfTestPassed();

/// Keyboard typematic — rate / delay indices currently shown by
/// the Keyboard sub-panel and pushed to the PS/2 controller. The
/// indices are the raw values accepted by Ps2KeyboardSetTypematic
/// (rate ∈ [0, 31], delay ∈ [0, 3]). Exposed so the session-
/// restore subsystem can round-trip them through SESSION.CFG;
/// the values otherwise reset to BIOS defaults at every boot.
u8 KeyboardTypematicRateIdx();
u8 KeyboardTypematicDelayIdx();

/// Apply rate + delay together. Both are clamped to the legal
/// ranges, then pushed to the controller via the same path the
/// F/S/D/Q keys take. Idempotent. Used by SessionRestoreApply.
void KeyboardSetTypematicIdx(u8 rate, u8 delay);

/// NTP auto-sync flag — true means the user has opted in to
/// NTP-driven RTC synchronisation. Persisted in SESSION.CFG
/// under `datetime.ntp`. The flag itself does not drive a
/// background sync task; pressing N on the DateTime panel
/// fires one live query when the flag is toggled on.
bool DateTimeNtpEnabled();
void DateTimeSetNtpEnabled(bool enabled);

// ---------------------------------------------------------------------------
// Pure freestanding theme-surface & Settings swatch helpers (also exercised
// directly by tests/host/test_settings_theme_swatches.cpp under ASan+UBSan).
// ---------------------------------------------------------------------------

/// Absolute Rec. 601 luminance difference between two 0x00RRGGBB colours.
constexpr duetos::u32 AbsLumaDiff(duetos::u32 a_rgb, duetos::u32 b_rgb)
{
    const duetos::u32 la = duetos::drivers::video::app_widgets::AppLuma(a_rgb);
    const duetos::u32 lb = duetos::drivers::video::app_widgets::AppLuma(b_rgb);
    return (la >= lb) ? (la - lb) : (lb - la);
}

/// Choose `preferred_rgb` when it holds >= 72 luma contrast over `bg_rgb`;
/// otherwise fall back to high-contrast light/dark ink for legibility.
constexpr duetos::u32 PickContrastingInk(duetos::u32 bg_rgb, duetos::u32 preferred_rgb)
{
    if (AbsLumaDiff(preferred_rgb, bg_rgb) >= 72U)
        return preferred_rgb & 0x00FFFFFFU;
    return (duetos::drivers::video::app_widgets::AppLuma(bg_rgb) > 128U)
               ? duetos::drivers::video::app_widgets::kAppInkLight
               : duetos::drivers::video::app_widgets::kAppInkDark;
}

/// Complete, contrast-checked interior surface palette resolved from an active
/// Theme. Ensures every kernel app adapts coherently to Aurora Dark, Aurora
/// Light, Duet Classic, Slate10, Amber, Classic, and HighContrast.
struct AppThemeSurface
{
    bool aurora;
    bool is_light;
    duetos::u32 bg;
    duetos::u32 fg;
    duetos::u32 fg_muted;
    duetos::u32 fg_dim;
    duetos::u32 header_fg;
    duetos::u32 ok_fg;
    duetos::u32 warn_fg;
    duetos::u32 danger_fg;
    duetos::u32 surface_recess;
    duetos::u32 surface_wash;
    duetos::u32 surface_line;
    duetos::u32 sel_bg;
    duetos::u32 sel_fg;
    duetos::u32 toolbar_bg;
    duetos::u32 footer_bg;
    duetos::u32 footer_fg;
};

/// `raw_client_rgb` is the window's client colour (`Theme::role_client`).
/// WindowDrawInternal paints the body of an app window in exactly that
/// colour, solid, on every theme, so it is the surface as it stands: the
/// tints below are resolved against it and a panel filled with `bg` meets
/// the body without a seam (tests/host/test_app_surface_solid_body.cpp).
/// The desktop colour and the glass alpha are not read: they only mattered
/// while the body was blended over the backdrop.
constexpr AppThemeSurface ResolveAppThemeSurface(duetos::u32 raw_client_rgb, duetos::u32 /*desktop_bg*/,
                                                 duetos::u32 console_fg, duetos::u32 taskbar_accent,
                                                 duetos::u32 accent_peer, duetos::u32 taskbar_bg,
                                                 duetos::u8 /*glass_alpha*/, bool aurora_wallpaper)
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::ReadableTint;
    using duetos::drivers::video::app_widgets::AppLuma;
    using duetos::drivers::video::app_widgets::AppPalette;
    using duetos::drivers::video::app_widgets::AppPaletteMake;

    const AppPalette pal = AppPaletteMake(raw_client_rgb & 0x00FFFFFFU, taskbar_accent, accent_peer, aurora_wallpaper);
    const bool light = AppLuma(pal.body) > 128U;

    AppThemeSurface s{};
    s.aurora = pal.aurora;
    s.is_light = light;
    s.bg = pal.body;
    s.fg = pal.aurora ? pal.ink : PickContrastingInk(pal.body, console_fg);
    s.fg_muted = pal.aurora ? pal.ink_2 : BlendOver(pal.body, s.fg, 184U);
    s.fg_dim = pal.aurora ? pal.ink_3 : BlendOver(pal.body, s.fg, 132U);

    s.ok_fg = light ? 0x000F7A38U : 0x0040E060U;
    s.warn_fg = light ? 0x009A5600U : 0x00F5B73AU;
    s.danger_fg = light ? 0x00B42318U : pal.danger;

    const bool near_black = !light && (AppLuma(pal.body) < 12U);
    s.surface_recess = pal.aurora
                           ? pal.recess
                           : (near_black ? BlendOver(pal.body, 0x00FFFFFFU, 16U)
                                         : BlendOver(pal.body, light ? 0x00091426U : 0x00000000U, light ? 20U : 48U));
    s.surface_wash = pal.aurora ? pal.wash : BlendOver(pal.body, light ? 0x00091426U : 0x00FFFFFFU, 18U);
    s.surface_line = pal.aurora ? pal.line : BlendOver(pal.body, light ? 0x00091426U : 0x00FFFFFFU, 36U);
    s.sel_bg = pal.aurora ? pal.sel : BlendOver(pal.body, pal.accent, 52U);
    s.sel_fg = ReadableTint(pal.accent, s.sel_bg);
    // Headings: the accent as text, on the body and on the panels laid over it.
    // Several themes' accents are too weak for that (2.6:1 on Duet Light).
    s.header_fg = ReadableTint(ReadableTint(ReadableTint(pal.accent, pal.body), s.surface_recess), s.surface_wash);
    s.toolbar_bg = pal.aurora ? pal.wash : (taskbar_bg & 0x00FFFFFFU);
    s.footer_bg = pal.aurora ? pal.wash : s.surface_recess;
    s.footer_fg = pal.aurora ? pal.ink_2 : s.fg_muted;
    return s;
}

/// Interactive theme swatch card catalog rendered in Settings -> Display.
struct ThemeSwatchCard
{
    duetos::u8 theme_id;
    bool aurora;
    const char* label;
    duetos::u32 desktop_bg;
    duetos::u32 window_bg;
    duetos::u32 title_bar;
    duetos::u32 accent;
    duetos::u32 accent_peer;
    duetos::u32 taskbar_bg;
    duetos::u32 border;
};

inline constexpr duetos::u32 kThemeSwatchCount = 6U;
inline constexpr duetos::u32 kThemeSwatchCols = 2U;
inline constexpr duetos::u32 kThemeSwatchRows = 3U;
inline constexpr duetos::u32 kThemeSwatchCardH = 46U;
inline constexpr duetos::u32 kThemeSwatchGapX = 6U;
inline constexpr duetos::u32 kThemeSwatchGapY = 6U;
inline constexpr duetos::u32 kThemeSwatchScrollBarReserve = 6U;
inline constexpr duetos::u32 kSettingsPanelScrollRowPx = 14U;

inline constexpr ThemeSwatchCard kThemeSwatches[kThemeSwatchCount] = {
    {3U, true, "Aurora Dark", 0x000B0E13U, 0x00141A22U, 0x00207A6FU, 0x002DD4BFU, 0x00FFC046U, 0x001C222BU,
     0x002A323CU},
    {4U, true, "Aurora Light", 0x00EDEFF2U, 0x00F4F5F7U, 0x000F8C80U, 0x000F8C80U, 0x00FFC046U, 0x00DDE1E6U,
     0x00B5BCC4U},
    {8U, false, "Duet Classic", 0x00008080U, 0x00C0C0C0U, 0x00404040U, 0x002DD4BFU, 0x002DD4BFU, 0x00C0C0C0U,
     0x00808080U},
    {1U, false, "Slate", 0x001F1F28U, 0x00252529U, 0x000078D7U, 0x000078D7U, 0x000078D7U, 0x0017171CU, 0x002D2D33U},
    {2U, false, "Amber", 0x000A0500U, 0x00100800U, 0x00804020U, 0x00FF9020U, 0x00FFA830U, 0x00140A00U, 0x00603018U},
    {9U, false, "High Contrast", 0x00000000U, 0x00000000U, 0x00FFFF00U, 0x00FFFF00U, 0x00FFFFFFU, 0x00000000U,
     0x00FFFFFFU},
};

struct SwatchCardPlacement
{
    duetos::i32 x;
    duetos::i32 y;
    duetos::u32 w;
    duetos::u32 h;
    bool valid;
};

constexpr duetos::u32 SwatchGridTotalHeight()
{
    return kThemeSwatchRows * kThemeSwatchCardH + (kThemeSwatchRows - 1U) * kThemeSwatchGapY;
}

constexpr SwatchCardPlacement ComputeSwatchCardRect(duetos::u32 grid_x, duetos::u32 grid_y, duetos::u32 avail_w,
                                                    duetos::u32 index, duetos::u32 scroll_y)
{
    if (index >= kThemeSwatchCount || avail_w <= kThemeSwatchScrollBarReserve + kThemeSwatchGapX + 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const duetos::u32 usable_w = avail_w - kThemeSwatchScrollBarReserve;
    const duetos::u32 card_w = (usable_w - kThemeSwatchGapX) / kThemeSwatchCols;
    if (card_w < 16U)
        return SwatchCardPlacement{0, 0, 0U, 0U, false};
    const duetos::u32 row = index / kThemeSwatchCols;
    const duetos::u32 col = index % kThemeSwatchCols;
    const duetos::i64 sx =
        static_cast<duetos::i64>(grid_x) + static_cast<duetos::i64>(col * (card_w + kThemeSwatchGapX));
    const duetos::i64 sy = static_cast<duetos::i64>(grid_y) +
                           static_cast<duetos::i64>(row * (kThemeSwatchCardH + kThemeSwatchGapY)) -
                           static_cast<duetos::i64>(scroll_y);
    return SwatchCardPlacement{static_cast<duetos::i32>(sx), static_cast<duetos::i32>(sy), card_w, kThemeSwatchCardH,
                               true};
}

constexpr duetos::u32 SwatchCardHitTest(duetos::u32 grid_x, duetos::u32 grid_y, duetos::u32 avail_w,
                                        duetos::u32 clip_y0, duetos::u32 clip_y1, duetos::u32 scroll_y, duetos::u32 px,
                                        duetos::u32 py)
{
    if (py < clip_y0 || py >= clip_y1 || px < grid_x || px >= grid_x + avail_w)
        return kThemeSwatchCount;
    for (duetos::u32 i = 0; i < kThemeSwatchCount; ++i)
    {
        const SwatchCardPlacement r = ComputeSwatchCardRect(grid_x, grid_y, avail_w, i, scroll_y);
        if (!r.valid)
            continue;
        const duetos::i64 pxi = static_cast<duetos::i64>(px);
        const duetos::i64 pyi = static_cast<duetos::i64>(py);
        if (pxi >= r.x && pxi < static_cast<duetos::i64>(r.x) + static_cast<duetos::i64>(r.w) && pyi >= r.y &&
            pyi < static_cast<duetos::i64>(r.y) + static_cast<duetos::i64>(r.h))
        {
            return i;
        }
    }
    return kThemeSwatchCount;
}

/// Look up index into `kThemeSwatches` for a `ThemeId` byte, or `kThemeSwatchCount` if absent.
constexpr duetos::u32 SwatchIndexForThemeId(duetos::u8 theme_id_raw)
{
    for (duetos::u32 i = 0; i < kThemeSwatchCount; ++i)
    {
        if (kThemeSwatches[i].theme_id == theme_id_raw)
            return i;
    }
    return kThemeSwatchCount;
}

/// Step the active Settings tab using mouse-wheel notches (`dz > 0` moves left toward General).
inline Panel StepSettingsTabByWheel(Panel cur, duetos::i32 dz)
{
    const duetos::u32 count = static_cast<duetos::u32>(Panel::kCount);
    const duetos::u32 next = ux::WheelStepSelection(static_cast<duetos::u32>(cur), count, dz, 1U);
    return static_cast<Panel>(next);
}

/// Smooth pixel-scroll stepper shared across every Settings tab (`3 * 14 = 42 px` default, `14 px` with Shift).
inline duetos::u32 StepSettingsPanelScrollY(duetos::u32 scroll_y, duetos::u32 total_h, duetos::u32 view_h,
                                            duetos::i32 dz, bool fine_step)
{
    const duetos::u32 step_px =
        fine_step ? kSettingsPanelScrollRowPx : (ux::kSmoothWheelRowsPerNotch * kSettingsPanelScrollRowPx);
    return ux::WheelStepViewTop(scroll_y, total_h, view_h, dz, step_px);
}

} // namespace duetos::apps::settings
