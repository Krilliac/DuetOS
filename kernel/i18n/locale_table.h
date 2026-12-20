#pragma once

#include "util/types.h"

/*
 * DuetOS - I18N Locale String Catalog (Wave 20 Track 15).
 *
 * Provides freestanding, zero-allocation localization across five built-in
 * locales (en-US, es-ES, fr-FR, de-DE, ja-JP), a BCP-47 language-tag parser
 * with primary-language fallback to en-US, active global and per-session
 * locale state guarded by a kernel spinlock, and a guaranteed non-null
 * message-catalog lookup table stored as explicit UTF-8 byte sequences.
 */

namespace duetos::i18n
{

enum class LocaleId : u8
{
    EnUs = 0,
    EsEs = 1,
    FrFr = 2,
    DeDe = 3,
    JaJp = 4,
    Count = 5,
};

inline constexpr u32 kLocaleCount = static_cast<u32>(LocaleId::Count);
inline constexpr u32 kMaxLocaleSessions = 16u;

enum class MsgId : u16
{
    Ok = 0,
    Cancel = 1,
    Apply = 2,
    Close = 3,
    Yes = 4,
    No = 5,
    FileOpen = 6,
    FileSave = 7,
    Settings = 8,
    NetworkConnected = 9,
    NetworkDisconnected = 10,
    BatteryLow = 11,
    Terminal = 12,
    Files = 13,
    DeviceManager = 14,
    KeyboardLayout = 15,
    AccessScreenReader = 16,
    AccessOnScreenKeyboard = 17,
    InputMethod = 18,
    SearchPlaceholder = 19,
    ConfirmShutdown = 20,
    WindowMinimized = 21,
    WindowMaximized = 22,
    Count = 23,
};

inline constexpr u32 kMsgCount = static_cast<u32>(MsgId::Count);

/// True iff `locale` is a valid built-in locale (`< LocaleId::Count`).
[[nodiscard]] constexpr bool IsValidLocale(LocaleId locale) noexcept
{
    return static_cast<u32>(locale) < kLocaleCount;
}

/// True iff the UI may offer `locale` in a picker: the locale is valid and
/// its catalog is readable with the glyphs the kernel ships.
[[nodiscard]] constexpr bool LocaleUiSelectable(LocaleId locale) noexcept
{
    // GAP: ja-JP stays out of the pickers. The fallback fonts now draw kana
    // and the catalog's kanji, and that is readable where text is 12 px or
    // taller (TTF chrome text, the IME overlay, the narrator caption). Most
    // app text is still the 8x8 path at scale 1, where a kanji gets 8 px and
    // cannot be read - offer ja-JP again when that text has a taller cell
    // (Roadmap, IME residual). Programmatic and shell setters still accept it.
    return IsValidLocale(locale) && locale != LocaleId::JaJp;
}

/// Next locale after `cur` that a UI picker may offer, wrapping around.
/// An invalid or non-selectable `cur` steps to the first selectable locale
/// after it. Falls back to en-US if nothing is selectable.
[[nodiscard]] constexpr LocaleId NextUiSelectableLocale(LocaleId cur) noexcept
{
    const u32 start = IsValidLocale(cur) ? static_cast<u32>(cur) : (kLocaleCount - 1u);
    for (u32 step = 1u; step <= kLocaleCount; ++step)
    {
        const LocaleId cand = static_cast<LocaleId>((start + step) % kLocaleCount);
        if (LocaleUiSelectable(cand))
        {
            return cand;
        }
    }
    return LocaleId::EnUs;
}

/// True iff `id` is a valid message identifier (`< MsgId::Count`).
[[nodiscard]] constexpr bool IsValidMsgId(MsgId id) noexcept
{
    return static_cast<u32>(id) < kMsgCount;
}

/// Canonical BCP-47 tag (e.g. "en-US", "ja-JP"). Falls back to "en-US" on invalid id.
[[nodiscard]] const char* LocaleTag(LocaleId locale) noexcept;

/// Native UTF-8 display name of `locale` (e.g. "English (US)", "Deutsch").
[[nodiscard]] const char* LocaleNativeName(LocaleId locale) noexcept;

/// Parse a BCP-47 language tag (case-insensitive, accepts '-' or '_', ignores
/// optional encoding suffix like ".UTF-8"). Performs exact language-region match
/// first, then primary-language fallback (e.g. "es-MX" -> EsEs, "fr-CA" -> FrFr),
/// and finally defaults to LocaleId::EnUs on unknown/empty/null input.
[[nodiscard]] LocaleId ParseLocaleTag(const char* tag) noexcept;

/// Look up a localized UTF-8 string for `(locale, id)`.
/// Guaranteed non-null: invalid or missing locale entries fall back to EnUs;
/// an out-of-range MsgId returns "".
[[nodiscard]] const char* LookupString(LocaleId locale, MsgId id) noexcept;

/// True iff `locale` has an explicit non-empty catalog entry for `id`.
[[nodiscard]] bool LocaleHasExplicitTranslation(LocaleId locale, MsgId id) noexcept;

/// Global active locale state (spinlock-guarded).
bool SetActiveLocale(LocaleId locale);
LocaleId SetActiveLocaleByTag(const char* tag);
[[nodiscard]] LocaleId GetActiveLocale();
[[nodiscard]] const char* LookupActiveString(MsgId id);

/// Per-session locale overrides (`session_id < kMaxLocaleSessions`).
/// Sessions without an override inherit the global active locale.
bool SetSessionLocale(u32 session_id, LocaleId locale);
bool ClearSessionLocale(u32 session_id);
[[nodiscard]] bool HasSessionLocale(u32 session_id);
[[nodiscard]] LocaleId GetSessionLocale(u32 session_id);
[[nodiscard]] const char* LookupSessionString(u32 session_id, MsgId id);

/// Reset global locale to EnUs and clear all per-session overrides.
void ResetLocaleState();

} // namespace duetos::i18n
