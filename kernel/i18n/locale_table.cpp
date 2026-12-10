#include "i18n/locale_table.h"

#include "sync/spinlock.h"

namespace duetos::i18n
{

namespace
{

struct SessionLocaleSlot
{
    bool has_override;
    LocaleId locale;
};

constinit sync::SpinLock g_locale_lock{};
constinit LocaleId g_active_locale = LocaleId::EnUs;
constinit SessionLocaleSlot g_session_locales[kMaxLocaleSessions] = {};

constexpr const char* kLocaleTags[kLocaleCount] = {
    "en-US", "es-ES", "fr-FR", "de-DE", "ja-JP",
};

constexpr const char* kLocaleNativeNames[kLocaleCount] = {
    "English (US)",
    "Espa\xC3\xB1ol",
    ("Fran\xC3\xA7"
     "ais"),
    "Deutsch",
    "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E",
};

// All non-ASCII UTF-8 bytes are written with explicit \xNN hex escapes so
// Clang and MSVC emit identical UTF-8 byte sequences with zero C4566 warnings.
constexpr const char* kCatalog[kLocaleCount][kMsgCount] = {
    // LocaleId::EnUs
    {
        "OK",
        "Cancel",
        "Apply",
        "Close",
        "Yes",
        "No",
        "Open File",
        "Save File",
        "Settings",
        "Network Connected",
        "Network Disconnected",
        "Battery Low",
        "Terminal",
        "Files",
        "Device Manager",
        "Keyboard Layout",
        "Screen Reader",
        "On-Screen Keyboard",
        "Input Method",
        "Search...",
        "Shut down the system?",
        "Window Minimized",
        "Window Maximized",
    },
    // LocaleId::EsEs
    {
        "Aceptar",
        "Cancelar",
        "Aplicar",
        "Cerrar",
        "S\xC3\xAD",
        "No",
        "Abrir archivo",
        "Guardar archivo",
        "Configuraci\xC3\xB3n",
        "Red conectada",
        "Red desconectada",
        ("Bater\xC3\xAD"
         "a baja"),
        "Terminal",
        "Archivos",
        "Administrador de dispositivos",
        "Distribuci\xC3\xB3n del teclado",
        "Lector de pantalla",
        "Teclado en pantalla",
        "M\xC3\xA9todo de entrada",
        "Buscar...",
        ("\xC2\xBF"
         "Apagar el sistema?"),
        "Ventana minimizada",
        "Ventana maximizada",
    },
    // LocaleId::FrFr
    {
        "OK",
        "Annuler",
        "Appliquer",
        "Fermer",
        "Oui",
        "Non",
        "Ouvrir un fichier",
        "Enregistrer le fichier",
        "Param\xC3\xA8tres",
        "R\xC3\xA9seau connect\xC3\xA9",
        ("R\xC3\xA9seau d\xC3\xA9"
         "connect\xC3\xA9"),
        "Batterie faible",
        "Terminal",
        "Fichiers",
        "Gestionnaire de p\xC3\xA9riph\xC3\xA9riques",
        "Disposition du clavier",
        ("Lecteur d'\xC3\xA9"
         "cran"),
        "Clavier visuel",
        "M\xC3\xA9thode de saisie",
        "Rechercher...",
        "\xC3\x89teindre le syst\xC3\xA8me ?",
        ("Fen\xC3\xAAtre r\xC3\xA9"
         "duite"),
        "Fen\xC3\xAAtre agrandie",
    },
    // LocaleId::DeDe
    {
        "OK",
        "Abbrechen",
        "Anwenden",
        ("Schlie\xC3\x9F"
         "en"),
        "Ja",
        "Nein",
        ("Datei \xC3\xB6"
         "ffnen"),
        "Datei speichern",
        "Einstellungen",
        "Netzwerk verbunden",
        "Netzwerk getrennt",
        "Akku schwach",
        "Terminal",
        "Dateien",
        "Ger\xC3\xA4te-Manager",
        "Tastaturlayout",
        "Bildschirmleser",
        "Bildschirmtastatur",
        "Eingabemethode",
        "Suchen...",
        "System herunterfahren?",
        "Fenster minimiert",
        "Fenster maximiert",
    },
    // LocaleId::JaJp
    {
        "OK",
        "\xE3\x82\xAD\xE3\x83\xA3\xE3\x83\xB3\xE3\x82\xBB\xE3\x83\xAB",
        "\xE9\x81\xA9\xE7\x94\xA8",
        "\xE9\x96\x89\xE3\x81\x98\xE3\x82\x8B",
        "\xE3\x81\xAF\xE3\x81\x84",
        "\xE3\x81\x84\xE3\x81\x84\xE3\x81\x88",
        "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE3\x82\x92\xE9\x96\x8B\xE3\x81\x8F",
        "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE3\x82\x92\xE4\xBF\x9D\xE5\xAD\x98",
        "\xE8\xA8\xAD\xE5\xAE\x9A",
        ("\xE3\x83\x8D\xE3\x83\x83\xE3\x83\x88\xE3\x83\xAF\xE3\x83\xBC\xE3\x82\xAF"
         "\xE6\x8E\xA5\xE7\xB6\x9A\xE6\xB8\x88\xE3\x81\xBF"),
        ("\xE3\x83\x8D\xE3\x83\x83\xE3\x83\x88\xE3\x83\xAF\xE3\x83\xBC\xE3\x82\xAF"
         "\xE6\x9C\xAA\xE6\x8E\xA5\xE7\xB6\x9A"),
        ("\xE3\x83\x90\xE3\x83\x83\xE3\x83\x86\xE3\x83\xAA\xE3\x83\xBC"
         "\xE6\xAE\x8B\xE9\x87\x8F\xE4\xBD\x8E\xE4\xB8\x8B"),
        "\xE3\x82\xBF\xE3\x83\xBC\xE3\x83\x9F\xE3\x83\x8A\xE3\x83\xAB",
        "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB",
        ("\xE3\x83\x87\xE3\x83\x90\xE3\x82\xA4\xE3\x82\xB9"
         "\xE3\x83\x9E\xE3\x83\x8D\xE3\x83\xBC\xE3\x82\xB8\xE3\x83\xA3\xE3\x83\xBC"),
        "\xE3\x82\xAD\xE3\x83\xBC\xE3\x83\x9C\xE3\x83\xBC\xE3\x83\x89\xE9\x85\x8D\xE5\x88\x97",
        ("\xE3\x82\xB9\xE3\x82\xAF\xE3\x83\xAA\xE3\x83\xBC\xE3\x83\xB3"
         "\xE3\x83\xAA\xE3\x83\xBC\xE3\x83\x80\xE3\x83\xBC"),
        ("\xE3\x82\xB9\xE3\x82\xAF\xE3\x83\xAA\xE3\x83\xBC\xE3\x83\xB3"
         "\xE3\x82\xAD\xE3\x83\xBC\xE3\x83\x9C\xE3\x83\xBC\xE3\x83\x89"),
        "\xE5\x85\xA5\xE5\x8A\x9B\xE3\x83\xA1\xE3\x82\xBD\xE3\x83\x83\xE3\x83\x89",
        "\xE6\xA4\x9C\xE7\xB4\xA2...",
        ("\xE3\x82\xB7\xE3\x83\xA3\xE3\x83\x83\xE3\x83\x88\xE3\x83\x80\xE3\x82\xA6\xE3\x83\xB3"
         "\xE3\x81\x97\xE3\x81\xBE\xE3\x81\x99\xE3\x81\x8B\xEF\xBC\x9F"),
        "\xE3\x82\xA6\xE3\x82\xA3\xE3\x83\xB3\xE3\x83\x89\xE3\x82\xA6\xE6\x9C\x80\xE5\xB0\x8F\xE5\x8C\x96",
        "\xE3\x82\xA6\xE3\x82\xA3\xE3\x83\xB3\xE3\x83\x89\xE3\x82\xA6\xE6\x9C\x80\xE5\xA4\xA7\xE5\x8C\x96",
    },
};

constexpr bool IsAsciiSpace(char c) noexcept
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

constexpr bool IsAsciiAlpha(char c) noexcept
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

constexpr bool IsAsciiAlnum(char c) noexcept
{
    return IsAsciiAlpha(c) || (c >= '0' && c <= '9');
}

constexpr char AsciiLower(char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

constexpr bool IsSubtagSep(char c) noexcept
{
    return c == '-' || c == '_';
}

bool TokenEqLower(const char* tok, u32 len, const char* literal_lower) noexcept
{
    u32 i = 0u;
    while (i < len && literal_lower[i] != '\0')
    {
        if (tok[i] != literal_lower[i])
        {
            return false;
        }
        ++i;
    }
    return i == len && literal_lower[i] == '\0';
}

} // namespace

const char* LocaleTag(LocaleId locale) noexcept
{
    if (!IsValidLocale(locale))
    {
        return kLocaleTags[static_cast<u32>(LocaleId::EnUs)];
    }
    return kLocaleTags[static_cast<u32>(locale)];
}

const char* LocaleNativeName(LocaleId locale) noexcept
{
    if (!IsValidLocale(locale))
    {
        return kLocaleNativeNames[static_cast<u32>(LocaleId::EnUs)];
    }
    return kLocaleNativeNames[static_cast<u32>(locale)];
}

LocaleId ParseLocaleTag(const char* tag) noexcept
{
    if (tag == nullptr)
    {
        return LocaleId::EnUs;
    }

    // Trim leading ASCII whitespace.
    u32 pos = 0u;
    while (pos < 64u && IsAsciiSpace(tag[pos]))
    {
        ++pos;
    }
    if (tag[pos] == '\0')
    {
        return LocaleId::EnUs;
    }

    // Extract primary language subtag (2..8 ASCII letters per BCP-47).
    char lang[12] = {};
    u32 lang_len = 0u;
    while (tag[pos] != '\0' && IsAsciiAlpha(tag[pos]) && lang_len < 11u)
    {
        lang[lang_len++] = AsciiLower(tag[pos++]);
    }
    if (lang_len < 2u)
    {
        return LocaleId::EnUs;
    }

    // Next byte must be end-of-string, subtag separator, whitespace, or POSIX ".codeset"/"@mod".
    if (tag[pos] != '\0' && !IsSubtagSep(tag[pos]) && !IsAsciiSpace(tag[pos]) && tag[pos] != '.' && tag[pos] != '@')
    {
        return LocaleId::EnUs;
    }

    // Optionally extract the first 2-letter region subtag (skipping a 4-letter script subtag if present).
    char region[8] = {};
    u32 region_len = 0u;
    for (u32 subtag_idx = 0u; subtag_idx < 2u && IsSubtagSep(tag[pos]); ++subtag_idx)
    {
        ++pos;
        char sub[12] = {};
        u32 sub_len = 0u;
        while (tag[pos] != '\0' && IsAsciiAlnum(tag[pos]) && sub_len < 11u)
        {
            sub[sub_len++] = AsciiLower(tag[pos++]);
        }
        if (sub_len == 2u && IsAsciiAlpha(sub[0]) && IsAsciiAlpha(sub[1]))
        {
            region[0] = sub[0];
            region[1] = sub[1];
            region_len = 2u;
            break;
        }
    }

    // Pass 1: exact language + region match against canonical locales.
    if (region_len == 2u)
    {
        if (TokenEqLower(lang, lang_len, "en") && TokenEqLower(region, region_len, "us"))
        {
            return LocaleId::EnUs;
        }
        if (TokenEqLower(lang, lang_len, "es") && TokenEqLower(region, region_len, "es"))
        {
            return LocaleId::EsEs;
        }
        if (TokenEqLower(lang, lang_len, "fr") && TokenEqLower(region, region_len, "fr"))
        {
            return LocaleId::FrFr;
        }
        if (TokenEqLower(lang, lang_len, "de") && TokenEqLower(region, region_len, "de"))
        {
            return LocaleId::DeDe;
        }
        if (TokenEqLower(lang, lang_len, "ja") && TokenEqLower(region, region_len, "jp"))
        {
            return LocaleId::JaJp;
        }
    }

    // Pass 2: primary-language fallback (e.g. "es-MX" -> EsEs, "fr-CA" -> FrFr, "de-AT" -> DeDe).
    if (TokenEqLower(lang, lang_len, "es"))
    {
        return LocaleId::EsEs;
    }
    if (TokenEqLower(lang, lang_len, "fr"))
    {
        return LocaleId::FrFr;
    }
    if (TokenEqLower(lang, lang_len, "de"))
    {
        return LocaleId::DeDe;
    }
    if (TokenEqLower(lang, lang_len, "ja") || TokenEqLower(lang, lang_len, "jpn"))
    {
        return LocaleId::JaJp;
    }

    // Pass 3: default fallback to en-US.
    return LocaleId::EnUs;
}

const char* LookupString(LocaleId locale, MsgId id) noexcept
{
    if (!IsValidMsgId(id))
    {
        return "";
    }
    const u32 msg_idx = static_cast<u32>(id);
    if (IsValidLocale(locale))
    {
        const char* entry = kCatalog[static_cast<u32>(locale)][msg_idx];
        if (entry != nullptr && entry[0] != '\0')
        {
            return entry;
        }
    }
    const char* fallback = kCatalog[static_cast<u32>(LocaleId::EnUs)][msg_idx];
    return (fallback != nullptr) ? fallback : "";
}

bool LocaleHasExplicitTranslation(LocaleId locale, MsgId id) noexcept
{
    if (!IsValidLocale(locale) || !IsValidMsgId(id))
    {
        return false;
    }
    const char* entry = kCatalog[static_cast<u32>(locale)][static_cast<u32>(id)];
    return entry != nullptr && entry[0] != '\0';
}

bool SetActiveLocale(LocaleId locale)
{
    if (!IsValidLocale(locale))
    {
        return false;
    }
    sync::SpinLockGuard guard(g_locale_lock);
    g_active_locale = locale;
    return true;
}

LocaleId SetActiveLocaleByTag(const char* tag)
{
    const LocaleId resolved = ParseLocaleTag(tag);
    sync::SpinLockGuard guard(g_locale_lock);
    g_active_locale = resolved;
    return resolved;
}

LocaleId GetActiveLocale()
{
    sync::SpinLockGuard guard(g_locale_lock);
    return g_active_locale;
}

const char* LookupActiveString(MsgId id)
{
    return LookupString(GetActiveLocale(), id);
}

bool SetSessionLocale(u32 session_id, LocaleId locale)
{
    if (session_id >= kMaxLocaleSessions || !IsValidLocale(locale))
    {
        return false;
    }
    sync::SpinLockGuard guard(g_locale_lock);
    g_session_locales[session_id].has_override = true;
    g_session_locales[session_id].locale = locale;
    return true;
}

bool ClearSessionLocale(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_locale_lock);
    g_session_locales[session_id].has_override = false;
    g_session_locales[session_id].locale = LocaleId::EnUs;
    return true;
}

bool HasSessionLocale(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_locale_lock);
    return g_session_locales[session_id].has_override;
}

LocaleId GetSessionLocale(u32 session_id)
{
    sync::SpinLockGuard guard(g_locale_lock);
    if (session_id < kMaxLocaleSessions && g_session_locales[session_id].has_override)
    {
        return g_session_locales[session_id].locale;
    }
    return g_active_locale;
}

const char* LookupSessionString(u32 session_id, MsgId id)
{
    return LookupString(GetSessionLocale(session_id), id);
}

void ResetLocaleState()
{
    sync::SpinLockGuard guard(g_locale_lock);
    g_active_locale = LocaleId::EnUs;
    for (u32 i = 0u; i < kMaxLocaleSessions; ++i)
    {
        g_session_locales[i].has_override = false;
        g_session_locales[i].locale = LocaleId::EnUs;
    }
}

} // namespace duetos::i18n
