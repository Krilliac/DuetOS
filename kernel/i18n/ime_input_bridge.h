#pragma once

#include "drivers/input/ime.h"
#include "i18n/locale_table.h"
#include "util/types.h"

/*
 * DuetOS - Per-Session Keyboard-to-IME Preedit/Candidate Overlay Router &
 * Settings Locale Switcher (Wave 21 Track 15).
 *
 * Bridges `duetos::i18n` session locales, `duetos::drivers::input::ime`
 * per-session state machines, and `duetos::accessibility` narrator/compositor
 * notifications:
 *   - `ImeInputBridge` owns up to `kMaxLocaleSessions = 16` independent
 *     `ImeContext` instances plus per-session focused target geometry
 *     (`window_id`, `anchor_x`, `anchor_y`, `cursor_height`).
 *   - Routes logical key events through `ImeFeedKey` and exposes a compact
 *     `ImeOverlayState` snapshot (`visible`, `mode`, `preedit`,
 *     `candidate_count`, `candidates[][]`, `selected_candidate`, anchor).
 *   - `ApplySettingsLocaleSelection` parses a BCP-47 tag, updates the session
 *     locale, optionally synchronizes the default IME mode (`JaJp` ->
 *     `RomajiKana`, `EsEs`/`FrFr`/`DeDe` -> `DeadKeyLatin`, `EnUs` ->
 *     `DirectAscii`), safely resets stale in-flight composition, refreshes
 *     bound localized a11y labels, and announces the locale switch via
 *     `accessibility::AnnounceLiveRegion`.
 *   - Declares the Wave 21 Track 15 boot self-test `I18nA11yBridgeSelfTest()`.
 *
 * Freestanding C++23: no STL, no heap, no floating-point, small stack frames,
 * and zero logging/probes inside spinlock guards.
 */

namespace duetos::accessibility
{
class A11yCompositorBridge;
} // namespace duetos::accessibility

namespace duetos::i18n
{

/// Map a canonical `LocaleId` to its default IME mode for Settings sync.
[[nodiscard]] constexpr drivers::input::ime::ImeMode DefaultImeModeForLocale(LocaleId locale) noexcept
{
    switch (locale)
    {
    case LocaleId::JaJp:
        return drivers::input::ime::ImeMode::RomajiKana;
    case LocaleId::EsEs:
    case LocaleId::FrFr:
    case LocaleId::DeDe:
        return drivers::input::ime::ImeMode::DeadKeyLatin;
    case LocaleId::EnUs:
    case LocaleId::Count:
    default:
        return drivers::input::ime::ImeMode::DirectAscii;
    }
}

struct ImeFocusTarget
{
    u32 window_id = 0u;
    i32 anchor_x = 0;
    i32 anchor_y = 0;
    u32 cursor_height = 0u;
};

struct ImeOverlayState
{
    bool visible = false;
    drivers::input::ime::ImeMode mode = drivers::input::ime::ImeMode::DirectAscii;
    u32 window_id = 0u;
    i32 anchor_x = 0;
    i32 anchor_y = 0;
    u32 cursor_height = 0u;
    char preedit[drivers::input::ime::kMaxPreeditBytes] = {};
    u32 preedit_len = 0u;
    u32 candidate_count = 0u;
    char candidates[drivers::input::ime::kMaxCandidates][drivers::input::ime::kMaxCandidateBytes] = {};
    u32 selected_candidate = 0u;
};

struct SessionImeSlot
{
    drivers::input::ime::ImeContext ctx = {};
    ImeFocusTarget focus = {};
};

class ImeInputBridge
{
  public:
    constexpr ImeInputBridge() = default;

    /// Reset all `kMaxLocaleSessions` slots to `DirectAscii` with cleared
    /// compositions and cleared focus targets.
    void Reset();

    /// Update the active focused window and caret anchor for `session_id`.
    /// Changing to a different `window_id` safely resets stale composition.
    bool SetFocusTarget(u32 session_id, u32 window_id, i32 anchor_x, i32 anchor_y, u32 cursor_height);

    /// Clear `session_id`'s focus target and reset any active composition.
    bool ClearFocusTarget(u32 session_id);

    /// Read a snapshot of `session_id`'s focus target into `*out`.
    bool GetFocusTarget(u32 session_id, ImeFocusTarget* out);

    /// Switch `session_id`'s IME mode (clearing any active composition).
    bool SetSessionImeMode(u32 session_id, drivers::input::ime::ImeMode mode);
    [[nodiscard]] drivers::input::ime::ImeMode GetSessionImeMode(u32 session_id);

    /// Cancel/clear any in-flight composition for `session_id` without changing mode.
    bool ResetSessionComposition(u32 session_id);
    [[nodiscard]] bool IsSessionComposing(u32 session_id);

    /// Route one logical key event into `session_id`'s IME context via `ImeFeedKey`.
    /// When `out_overlay` is non-null, writes the updated overlay snapshot.
    [[nodiscard]] drivers::input::ime::ImeResult RouteKey(u32 session_id, u16 keycode, bool is_release = false,
                                                          ImeOverlayState* out_overlay = nullptr);

    /// Convenience wrapper for feeding a printable ASCII character press.
    [[nodiscard]] drivers::input::ime::ImeResult RouteChar(u32 session_id, char ch,
                                                           ImeOverlayState* out_overlay = nullptr);

    /// Programmatically select candidate `index` for `session_id`.
    bool SelectCandidate(u32 session_id, u32 index, ImeOverlayState* out_overlay = nullptr);

    /// Copy the current preedit/candidate overlay snapshot for `session_id` into `*out`.
    bool GetOverlayState(u32 session_id, ImeOverlayState* out);

    /// Settings Locale Switcher:
    ///   1. Parses `bcp47_tag` and updates `i18n::SetSessionLocale(session_id, locale)`.
    ///   2. When `sync_ime_mode` is true, switches `session_id`'s IME mode to
    ///      `DefaultImeModeForLocale(locale)` (resetting stale composition);
    ///      otherwise resets any stale composition while preserving the current mode.
    ///   3. Refreshes localized accessibility labels on `compositor` (or
    ///      `accessibility::GlobalA11yCompositor()` when `compositor == nullptr`).
    ///   4. Announces the locale switch via `accessibility::AnnounceLiveRegion`.
    bool ApplySettingsLocaleSelection(u32 session_id, const char* bcp47_tag, bool sync_ime_mode = true,
                                      accessibility::A11yCompositorBridge* compositor = nullptr);

  private:
    static void BuildOverlaySnapshot(const SessionImeSlot& slot, ImeOverlayState* out) noexcept;

    SessionImeSlot m_sessions[kMaxLocaleSessions] = {};
};

/// Global kernel per-session IME input bridge instance.
[[nodiscard]] ImeInputBridge& GlobalImeInputBridge() noexcept;

/// Convenience free-function wrapper over `GlobalImeInputBridge().ApplySettingsLocaleSelection(...)`.
bool ApplySettingsLocaleSelection(u32 session_id, const char* bcp47_tag, bool sync_ime_mode = true,
                                  accessibility::A11yCompositorBridge* compositor = nullptr);

/// Wave 21 Track 15 combined boot self-test covering A11yCompositorBridge,
/// localized UI label refresh, ImeInputBridge preedit/candidate overlays,
/// and Settings locale switcher narrator announcements.
void I18nA11yBridgeSelfTest();

} // namespace duetos::i18n
