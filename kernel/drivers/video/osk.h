#pragma once

#include "drivers/input/input_source.h"
#include "util/types.h"

/*
 * DuetOS Accessibility On-Screen Keyboard (OSK) — Wave 19.
 *
 * Split architecture:
 *   - `osk.h` (this header): pure freestanding key matrices (Normal QWERTY,
 *     Shift, Symbols `123`, Extended Symbols `#+=`, Navigation row), docked
 *     bottom-center geometry (`ComputeOskRect`), per-key hit-testing
 *     (`OskHitTestKey`), and the interactive sticky/latched modifier state
 *     machine (`OskState`). Depends only on `util/types.h` and compiles
 *     identically under bare-metal x86_64 and `DUETOS_HOST_TEST=1`.
 *   - `osk.cpp`: implements the layout tables, state transitions, kernel
 *     compositor renderer (`OskPaint` respecting `ShellStyleConfig`/`Theme`
 *     tokens, keycap bevels, sticky modifier LED highlights, high-contrast
 *     hover/press state, and close grip), the default emit sink (injects
 *     into the kernel keyboard queue, so OSK keys take the same route as
 *     physical ones), and `OskSelfTest()` (always leaves OSK hidden).
 *
 * How users reach it: Ctrl+Alt+O, the ON-SCREEN KEYBOARD entry of the Start
 * and desktop menus (menu action 51), and the Settings > Display toggle. All
 * three call `OskToggleWithNotice`. Visibility persists as `a11y.osk` in
 * SESSION.CFG.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kOskMaxRows = 5u;
inline constexpr u32 kOskMaxCols = 14u;
inline constexpr u32 kOskTotalWidthUnits = 60u; // Every row sums to 60 quarter-key units.
inline constexpr u32 kOskGripBarH = 22u;
inline constexpr u32 kOskPadX = 8u;
inline constexpr u32 kOskPadY = 6u;
inline constexpr u32 kOskKeyGapX = 4u;
inline constexpr u32 kOskKeyGapY = 4u;
inline constexpr u32 kOskKeyH = 34u;
inline constexpr u32 kOskPreferredW = 740u;

// Modifier bitmask matching `drivers/input/ps2kbd.h::KeyModifier`.
inline constexpr u8 kOskModShift = 1u << 0;
inline constexpr u8 kOskModCtrl = 1u << 1;
inline constexpr u8 kOskModAlt = 1u << 2;
inline constexpr u8 kOskModCapsLock = 1u << 4;

// Logical keycodes matching `drivers/input/ps2kbd.h::KeyCode`.
inline constexpr u16 kOskKeyNone = 0u;
inline constexpr u16 kOskKeyBackspace = 0x08u;
inline constexpr u16 kOskKeyTab = 0x09u;
inline constexpr u16 kOskKeyEnter = 0x0Au;
inline constexpr u16 kOskKeyEsc = 0x1Bu;
inline constexpr u16 kOskKeyArrowUp = 0x100u;
inline constexpr u16 kOskKeyArrowDown = 0x101u;
inline constexpr u16 kOskKeyArrowLeft = 0x102u;
inline constexpr u16 kOskKeyArrowRight = 0x103u;
inline constexpr u16 kOskKeyHome = 0x104u;
inline constexpr u16 kOskKeyEnd = 0x105u;
inline constexpr u16 kOskKeyDelete = 0x109u;

enum class OskLayer : u8
{
    Normal = 0, // Lowercase QWERTY + digits
    Shift = 1,  // Uppercase QWERTY + shifted symbols
    Sym = 2,    // Symbols `123` layer
    SymAlt = 3, // Extended symbols `#+=` layer
};

enum class OskKeyKind : u8
{
    Char = 0,
    Backspace = 1,
    Tab = 2,
    CapsLock = 3,
    Enter = 4,
    Shift = 5,
    Ctrl = 6,
    Alt = 7,
    LayerSym = 8,
    LayerSymAlt = 9,
    Space = 10,
    Esc = 11,
    ArrowUp = 12,
    ArrowDown = 13,
    ArrowLeft = 14,
    ArrowRight = 15,
    Home = 16,
    End = 17,
    Delete = 18,
    Dismiss = 19,
};

enum class OskModState : u8
{
    Off = 0,
    Sticky = 1, // One-shot: clears automatically after the next non-modifier key release
    Locked = 2, // Latched until tapped again
};

struct OskRect
{
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;

    [[nodiscard]] constexpr bool IsEmpty() const noexcept { return w == 0u || h == 0u; }

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        if (w == 0u || h == 0u)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(w);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(h);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

struct OskKey
{
    const char* label;
    char ch;
    u16 keycode;
    u16 width_units; // Relative width in quarter-key units (row sum == kOskTotalWidthUnits)
    OskKeyKind kind;
};

struct OskLayoutRow
{
    u32 count;
    OskKey keys[kOskMaxCols];
};

struct OskEmittedKey
{
    char ch = '\0';    // Resolved ASCII byte (0 for non-ASCII nav keys)
    u16 keycode = 0u;  // Logical keycode (ASCII or kOskKey*)
    u8 modifiers = 0u; // Active kOskMod* bitmask
    bool is_release = false;
    // True for a character key. With Ctrl latched a character key resolves
    // `ch` / `keycode` to a C0 control byte (Ctrl+H -> 0x08), which collides
    // with the named Backspace / Tab / Enter keycodes; this tells them apart.
    bool from_char_key = false;
    // Desktop input line this key belongs to (OskState::EmitSource): Remote
    // when a Remote pointer pressed it, or pressed it on modifiers a Remote
    // pointer armed. The default sink copies it into input::KeyEvent::source,
    // so the kbd reader dispatches the key on that line, never as the console.
    input::InputSource source = input::InputSource::Local;
};

/// Logical key code the kernel keyboard queue (`input::KeyEvent::code`)
/// carries for an emitted OSK key. Named keys pass through. A character key
/// pressed with Ctrl latched goes back from its C0 control byte to the letter
/// (Ctrl+C: 0x03 -> 'c', or 'C' with Shift), because the hotkey chain in
/// core/boot_tasks.cpp matches the letter plus the Ctrl modifier bit.
[[nodiscard]] constexpr u16 OskKeyEventCode(const OskEmittedKey& ev) noexcept
{
    if (ev.from_char_key && (ev.modifiers & kOskModCtrl) != 0u && ev.keycode >= 0x01u && ev.keycode <= 0x1Au)
    {
        const u16 base = ((ev.modifiers & kOskModShift) != 0u) ? static_cast<u16>('A') : static_cast<u16>('a');
        return static_cast<u16>(base + ev.keycode - 1u);
    }
    return ev.keycode;
}

/// Injected key-emission sink invoked on virtual key press and release.
using OskKeyEmitFn = void (*)(const OskEmittedKey& ev, void* user_ctx);

struct OskHitResult
{
    bool hit = false;
    bool is_close = false;
    u32 row = 0u;
    u32 col = 0u;
};

struct OskState
{
    bool visible = false;
    bool docked = true;

    // Active base layer (`Normal` vs `Sym` vs `SymAlt`); `Shift` is resolved
    // dynamically from `shift_state` when `base_layer == Normal`.
    OskLayer base_layer = OskLayer::Normal;

    // Sticky / latched modifier state.
    OskModState shift_state = OskModState::Off;
    OskModState ctrl_state = OskModState::Off;
    OskModState alt_state = OskModState::Off;
    bool caps_lock = false;

    // Hover & press visual tracking.
    bool has_hover = false;
    bool hover_close = false;
    u32 hover_row = 0u;
    u32 hover_col = 0u;

    bool has_pressed = false;
    bool pressed_close = false;
    u32 pressed_row = 0u;
    u32 pressed_col = 0u;
    OskEmittedKey pressed_ev = {};
    bool pressed_emitted = false;

    // Input provenance (drivers/input/input_source.h). `feed_source` is the
    // desktop line of the pointer input being fed right now: the kernel
    // OskHandleMouse sets it from CurrentDesktopInputSource() before every
    // OskFeedMouse. `modifier_remote` records that a non-Local line changed
    // the sticky modifiers / CapsLock since they were last all off, so a
    // Remote client cannot arm Ctrl+Alt and have a Local tap complete the
    // chord with the console's authority.
    input::InputSource feed_source = input::InputSource::Local;
    bool modifier_remote = false;

    // Injected output sink.
    OskKeyEmitFn emit_fn = nullptr;
    void* emit_ctx = nullptr;

    [[nodiscard]] constexpr bool ShiftActive() const noexcept { return shift_state != OskModState::Off; }
    [[nodiscard]] constexpr bool CtrlActive() const noexcept { return ctrl_state != OskModState::Off; }
    [[nodiscard]] constexpr bool AltActive() const noexcept { return alt_state != OskModState::Off; }

    [[nodiscard]] constexpr u8 ActiveModifiers() const noexcept
    {
        u8 m = 0u;
        if (ShiftActive())
        {
            m |= kOskModShift;
        }
        if (CtrlActive())
        {
            m |= kOskModCtrl;
        }
        if (AltActive())
        {
            m |= kOskModAlt;
        }
        if (caps_lock)
        {
            m |= kOskModCapsLock;
        }
        return m;
    }

    /// Call after every change to the sticky modifiers / CapsLock: marks the
    /// modifier set Remote when the feeding line is not Local, and drops the
    /// mark once no modifier is active any more.
    constexpr void NoteModifierChange() noexcept
    {
        if (feed_source != input::InputSource::Local)
        {
            modifier_remote = true;
        }
        if (ActiveModifiers() == 0u)
        {
            modifier_remote = false;
        }
    }

    /// Line an emitted key belongs to. Fail closed: Remote unless the pointer
    /// pressing the key is Local and no active modifier was armed remotely.
    [[nodiscard]] constexpr input::InputSource EmitSource() const noexcept
    {
        const bool remote = feed_source != input::InputSource::Local || (modifier_remote && ActiveModifiers() != 0u);
        return remote ? input::InputSource::Remote : input::InputSource::Local;
    }

    constexpr void Show() noexcept { visible = true; }

    constexpr void Hide() noexcept
    {
        visible = false;
        has_hover = false;
        hover_close = false;
        has_pressed = false;
        pressed_close = false;
        pressed_emitted = false;
    }

    constexpr void Toggle() noexcept
    {
        if (visible)
        {
            Hide();
        }
        else
        {
            Show();
        }
    }

    constexpr void ResetModifiers() noexcept
    {
        shift_state = OskModState::Off;
        ctrl_state = OskModState::Off;
        alt_state = OskModState::Off;
        caps_lock = false;
        base_layer = OskLayer::Normal;
        modifier_remote = false;
    }
};

/// Resolve the currently displayed layout layer for `state`.
[[nodiscard]] constexpr OskLayer OskEffectiveLayer(const OskState& state) noexcept
{
    if (state.base_layer == OskLayer::Sym || state.base_layer == OskLayer::SymAlt)
    {
        return state.base_layer;
    }
    return state.ShiftActive() ? OskLayer::Shift : OskLayer::Normal;
}

/// Compute the docked bottom-center OSK panel rectangle inside `(fb_w, fb_h)`
/// sitting `bottom_margin` pixels above the taskbar of height `taskbar_h`.
/// Returns an empty rect on degenerate viewports.
[[nodiscard]] constexpr OskRect ComputeOskRect(u32 fb_w, u32 fb_h, u32 taskbar_h = 44u, u32 bottom_margin = 8u) noexcept
{
    if (fb_w < 240u || fb_h < 180u)
    {
        return OskRect{};
    }
    const u32 avail_w = (fb_w > 16u) ? (fb_w - 16u) : fb_w;
    const u32 panel_w = (avail_w >= kOskPreferredW) ? kOskPreferredW : avail_w;

    const u32 full_h = kOskGripBarH + 2u * kOskPadY + kOskMaxRows * kOskKeyH + (kOskMaxRows - 1u) * kOskKeyGapY;
    const u32 reserve_bottom = (taskbar_h + bottom_margin < fb_h) ? (taskbar_h + bottom_margin) : 0u;
    const u32 avail_h = (fb_h > reserve_bottom + 8u) ? (fb_h - reserve_bottom - 8u) : fb_h;
    const u32 panel_h = (avail_h >= full_h) ? full_h : avail_h;
    if (panel_h < kOskGripBarH + 2u * kOskPadY + kOskMaxRows * 12u)
    {
        return OskRect{};
    }

    const u32 px = (fb_w - panel_w) / 2u;
    const u32 py = (fb_h >= reserve_bottom + panel_h) ? (fb_h - reserve_bottom - panel_h) : 0u;
    return OskRect{px, py, panel_w, panel_h};
}

/// Close / dismiss grip button rectangle at the right edge of the OSK grip bar.
[[nodiscard]] constexpr OskRect ComputeOskCloseButtonRect(const OskRect& panel) noexcept
{
    if (panel.IsEmpty() || panel.w < 32u || panel.h < kOskGripBarH)
    {
        return OskRect{};
    }
    constexpr u32 kBtnW = 20u;
    constexpr u32 kBtnH = 16u;
    return OskRect{panel.x + panel.w - kOskPadX - kBtnW, panel.y + (kOskGripBarH - kBtnH) / 2u, kBtnW, kBtnH};
}

/// Access one row of the static virtual key matrix for `layer` (`row < kOskMaxRows`).
const OskLayoutRow& OskLayerRow(OskLayer layer, u32 row) noexcept;

/// Compute the exact screen-space bounding box of key `(row, col)` inside `panel`.
OskRect ComputeOskKeyRect(const OskRect& panel, OskLayer layer, u32 row, u32 col) noexcept;

/// Hit-test `(x, y)` against the OSK close grip and every keycap on the active layer.
OskHitResult OskHitTestKey(const OskState& state, u32 x, u32 y, u32 fb_w, u32 fb_h, u32 taskbar_h = 44u) noexcept;

/// Programmatic key press / release / tap drivers against `state`.
bool OskPressKey(OskState& state, u32 row, u32 col) noexcept;
bool OskReleaseKey(OskState& state) noexcept;
bool OskTapKey(OskState& state, u32 row, u32 col) noexcept;

/// Interactive mouse driver for `state`: updates hover, handles close-grip
/// dismiss, sticky/locked modifier transitions, and virtual key emission.
/// Returns true iff the event landed inside the OSK or changed OSK state.
bool OskFeedMouse(OskState& state, u32 x, u32 y, bool press_edge, bool release_edge, u32 fb_w, u32 fb_h,
                  u32 taskbar_h = 44u) noexcept;

/// Pure core self-test (no framebuffer/serial dependencies) exercising geometry,
/// all 4 layers, sticky/locked modifiers, hit-testing, and sink emission.
bool OskRunCoreSelfTest() noexcept;

// ---------------------------------------------------------------------------
// Kernel-side global OSK instance, Theme/ShellStyle renderer, and boot selftest.
// ---------------------------------------------------------------------------

void OskShow();
void OskHide();
void OskToggle();
bool OskIsVisible();

/// Forget the key under the pointer. For a caller that moved the panel or
/// the pointer without a pointer packet (the relayout after a mode change):
/// the old highlight would stay on a key the pointer is no longer over.
/// The next pointer packet sets it again. Caller holds the compositor lock.
void OskClearHover();
#ifndef DUETOS_HOST_TEST
/// The one user-facing toggle: flips visibility and, when `announce` is set,
/// raises the on/off toast and logs `[ui] osk on|off`. The Ctrl+Alt+O hotkey,
/// the menu action and the Settings toggle all call this, so their wording
/// cannot drift. Caller holds CompositorLock. Returns the new visibility.
bool OskToggleWithNotice(bool announce = true);
#endif
bool OskContains(u32 x, u32 y);
/// Panel rectangle the global OSK currently paints, or an empty rect while
/// it is hidden (or the framebuffer is too small for it). Lets other
/// bottom-docked overlays (the narrator caption strip) stay clear of it.
[[nodiscard]] OskRect OskPanelRect();
bool OskHandleMouse(u32 x, u32 y, bool press_edge, bool release_edge);
void OskSetEmitSink(OskKeyEmitFn fn, void* user_ctx = nullptr);
void OskPaint();
void OskSelfTest();
bool OskSelfTestPassed();

} // namespace duetos::drivers::video
