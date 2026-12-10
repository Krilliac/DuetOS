/*
 * userland/libs/user32_32/user32_32_nls.h
 *
 * Pure code-page / character helpers for the i386 (PE32) user32
 * companion: the Windows-1252 conversion pair, DBCS lead-byte
 * classification, code-point-aware string stepping, and simple case
 * mapping. No syscalls and no globals beyond const tables, so the
 * same header is exercised by tests/host/test_user32_32_gap_closures.cpp.
 *
 * The process ANSI code page is 1252: kernel32_32's GetACP reports it
 * and these DLLs import nothing, so the value is mirrored here rather
 * than queried. Every "A" entry point in this DLL that has to interpret
 * a byte above 0x7F goes through this header.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments. Nothing allocates.
 */

#ifndef DUETOS_USER32_32_NLS_H
#define DUETOS_USER32_32_NLS_H

/* Win32 code-page identifiers (winnls.h). */
#define USER32_32_CP_ACP 0u
#define USER32_32_CP_OEMCP 1u
#define USER32_32_CP_MACCP 2u
#define USER32_32_CP_THREAD_ACP 3u

/* The code pages the pseudo identifiers above resolve to. */
#define USER32_32_ACP 1252u
#define USER32_32_OEMCP 437u
#define USER32_32_MACCP 10000u

/* Windows-1252 0x80..0x9F. The five bytes the code page leaves
 * undefined (0x81, 0x8D, 0x8F, 0x90, 0x9D) map to the C1 control of
 * the same value, which is what MultiByteToWideChar does without
 * MB_ERR_INVALID_CHARS. */
static const unsigned short user32_32_cp1252_c1[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};

/* One Windows-1252 byte -> UTF-16 code unit. Total: every byte maps. */
static inline unsigned short user32_32_cp1252_to_wide(unsigned char b)
{
    if (b >= 0x80u && b <= 0x9Fu)
        return user32_32_cp1252_c1[b - 0x80u];
    return (unsigned short)b;
}

/* One UTF-16 code unit -> Windows-1252 byte. Returns 1 and writes
 * `*out` when the code unit is representable, 0 otherwise (`*out` is
 * left untouched). A C1 control (U+0080..U+009F) narrows to the byte
 * of the same value, matching the Windows 1252 table; surrogates and
 * everything else outside the table are not representable. */
static inline int user32_32_wide_to_cp1252(unsigned short c, unsigned char* out)
{
    unsigned int i;
    if (c < 0x80u || (c >= 0xA0u && c <= 0xFFu))
    {
        *out = (unsigned char)c;
        return 1;
    }
    for (i = 0; i < 32u; ++i)
    {
        if (user32_32_cp1252_c1[i] == c)
        {
            *out = (unsigned char)(0x80u + i);
            return 1;
        }
    }
    if (c >= 0x80u && c <= 0x9Fu)
    {
        *out = (unsigned char)c;
        return 1;
    }
    return 0;
}

/* Narrow one code unit to the ANSI code page, substituting the Win32
 * default character '?' when it has no 1252 encoding. */
static inline char user32_32_wide_to_acp_char(unsigned short c)
{
    unsigned char b = (unsigned char)'?';
    (void)user32_32_wide_to_cp1252(c, &b);
    return (char)b;
}

/* Resolve CP_ACP / CP_OEMCP / CP_MACCP / CP_THREAD_ACP to the real
 * code page; any other value is already one. */
static inline unsigned int user32_32_resolve_code_page(unsigned int cp)
{
    switch (cp)
    {
    case USER32_32_CP_ACP:
    case USER32_32_CP_THREAD_ACP:
        return USER32_32_ACP;
    case USER32_32_CP_OEMCP:
        return USER32_32_OEMCP;
    case USER32_32_CP_MACCP:
        return USER32_32_MACCP;
    default:
        return cp;
    }
}

/* IsDBCSLeadByteEx for the double-byte code pages Windows ships:
 * 932 (Shift-JIS), 936 (GBK), 949 (Unified Hangul), 950 (Big5) and
 * 1361 (Johab). The ranges are the LeadByte arrays GetCPInfo reports
 * for each. Every other code page is single-byte and has none. */
static inline int user32_32_is_dbcs_lead_byte(unsigned int cp, unsigned char b)
{
    switch (user32_32_resolve_code_page(cp))
    {
    case 932u:
        return (b >= 0x81u && b <= 0x9Fu) || (b >= 0xE0u && b <= 0xFCu);
    case 936u:
    case 949u:
    case 950u:
        return b >= 0x81u && b <= 0xFEu;
    case 1361u:
        return (b >= 0x84u && b <= 0xD3u) || (b >= 0xD8u && b <= 0xDEu) || (b >= 0xE0u && b <= 0xF9u);
    default:
        return 0;
    }
}

/* 1 when the (resolved) code page has lead bytes at all. */
static inline int user32_32_code_page_is_dbcs(unsigned int cp)
{
    switch (user32_32_resolve_code_page(cp))
    {
    case 932u:
    case 936u:
    case 949u:
    case 950u:
    case 1361u:
        return 1;
    default:
        return 0;
    }
}

/* CharNextExA: step over one character of a string in code page `cp`.
 * A lead byte takes its trail byte with it; a lead byte that is the
 * last byte before the terminator is a one-byte step, so the result
 * never passes the NUL. `s` must be non-NULL and NUL-terminated. */
static inline const char* user32_32_char_next_a(unsigned int cp, const char* s)
{
    if (*s == '\0')
        return s;
    if (user32_32_is_dbcs_lead_byte(cp, (unsigned char)s[0]) && s[1] != '\0')
        return s + 2;
    return s + 1;
}

/* CharPrevExA: the start of the character preceding `cur`. In a
 * double-byte code page a trail byte cannot be told from a lead byte
 * by looking backwards, so this walks forward from `start`, exactly as
 * Windows does; a single-byte code page is the O(1) one-byte step.
 * `start` must be non-NULL; `cur` must point into the same string. */
static inline const char* user32_32_char_prev_a(unsigned int cp, const char* start, const char* cur)
{
    if (cur <= start)
        return start;
    if (!user32_32_code_page_is_dbcs(cp))
        return cur - 1;
    while (*start != '\0' && start < cur)
    {
        const char* next = user32_32_char_next_a(cp, start);
        if (next >= cur)
            break;
        start = next;
    }
    return start;
}

static inline int user32_32_is_high_surrogate(unsigned short c)
{
    return c >= 0xD800u && c <= 0xDBFFu;
}

static inline int user32_32_is_low_surrogate(unsigned short c)
{
    return c >= 0xDC00u && c <= 0xDFFFu;
}

/* CharNextW: step over one code point. A well-formed surrogate pair
 * is two code units; an unpaired surrogate is one. `s` must be
 * non-NULL and NUL-terminated. */
static inline const unsigned short* user32_32_char_next_w(const unsigned short* s)
{
    if (*s == 0)
        return s;
    if (user32_32_is_high_surrogate(s[0]) && user32_32_is_low_surrogate(s[1]))
        return s + 2;
    return s + 1;
}

/* CharPrevW: the start of the code point preceding `cur`. Steps back
 * over both halves of a surrogate pair when the pair lies inside
 * [start, cur). */
static inline const unsigned short* user32_32_char_prev_w(const unsigned short* start, const unsigned short* cur)
{
    if (cur <= start)
        return start;
    if (cur - start >= 2 && user32_32_is_low_surrogate(cur[-1]) && user32_32_is_high_surrogate(cur[-2]))
        return cur - 2;
    return cur - 1;
}

/* Simple (one code unit to one code unit) upper-case mapping for the
 * Basic Latin, Latin-1 Supplement, Latin Extended-A, Latin Extended
 * Additional, Greek, Cyrillic, Armenian and fullwidth Latin blocks.
 * Code units outside those blocks come back unchanged. */
static inline unsigned short user32_32_wide_upper(unsigned short c)
{
    if (c < 0x80u)
        return (c >= 'a' && c <= 'z') ? (unsigned short)(c - 0x20u) : c;
    if (c < 0x100u)
    {
        if (c == 0xB5u)
            return 0x039Cu; /* MICRO SIGN -> GREEK CAPITAL MU */
        if (c == 0xFFu)
            return 0x0178u;
        if (c >= 0xE0u && c <= 0xFEu && c != 0xF7u)
            return (unsigned short)(c - 0x20u);
        return c;
    }
    if (c < 0x180u)
    {
        if (c == 0x131u)
            return 'I';
        if (c == 0x17Fu)
            return 'S';
        if ((c >= 0x100u && c <= 0x12Fu) || (c >= 0x132u && c <= 0x137u) || (c >= 0x14Au && c <= 0x177u))
            return (c & 1u) ? (unsigned short)(c - 1u) : c;
        if ((c >= 0x139u && c <= 0x148u) || (c >= 0x179u && c <= 0x17Eu))
            return (c & 1u) ? c : (unsigned short)(c - 1u);
        return c;
    }
    if (c >= 0x386u && c <= 0x3CEu)
    {
        if (c == 0x3ACu)
            return 0x386u;
        if (c >= 0x3ADu && c <= 0x3AFu)
            return (unsigned short)(c - 37u);
        if (c == 0x3C2u)
            return 0x3A3u; /* final sigma */
        if (c >= 0x3B1u && c <= 0x3CBu)
            return (unsigned short)(c - 0x20u);
        if (c == 0x3CCu)
            return 0x38Cu;
        if (c == 0x3CDu || c == 0x3CEu)
            return (unsigned short)(c - 63u);
        return c;
    }
    if (c >= 0x400u && c <= 0x52Fu)
    {
        if (c >= 0x430u && c <= 0x44Fu)
            return (unsigned short)(c - 0x20u);
        if (c >= 0x450u && c <= 0x45Fu)
            return (unsigned short)(c - 0x50u);
        if ((c >= 0x460u && c <= 0x481u) || (c >= 0x48Au && c <= 0x4BFu) || c >= 0x4D0u)
            return (c & 1u) ? (unsigned short)(c - 1u) : c;
        if (c == 0x4CFu)
            return 0x4C0u;
        if (c >= 0x4C1u && c <= 0x4CEu)
            return (c & 1u) ? c : (unsigned short)(c - 1u);
        return c;
    }
    if (c >= 0x561u && c <= 0x586u)
        return (unsigned short)(c - 0x30u);
    if ((c >= 0x1E00u && c <= 0x1E95u) || (c >= 0x1EA0u && c <= 0x1EFFu))
        return (c & 1u) ? (unsigned short)(c - 1u) : c;
    if (c >= 0xFF41u && c <= 0xFF5Au)
        return (unsigned short)(c - 0x20u);
    return c;
}

/* Simple lower-case mapping; the inverse of user32_32_wide_upper over
 * the same blocks. */
static inline unsigned short user32_32_wide_lower(unsigned short c)
{
    if (c < 0x80u)
        return (c >= 'A' && c <= 'Z') ? (unsigned short)(c + 0x20u) : c;
    if (c < 0x100u)
    {
        if (c >= 0xC0u && c <= 0xDEu && c != 0xD7u)
            return (unsigned short)(c + 0x20u);
        return c;
    }
    if (c < 0x180u)
    {
        if (c == 0x130u)
            return 'i';
        if (c == 0x178u)
            return 0xFFu;
        if ((c >= 0x100u && c <= 0x12Fu) || (c >= 0x132u && c <= 0x137u) || (c >= 0x14Au && c <= 0x177u))
            return (c & 1u) ? c : (unsigned short)(c + 1u);
        if ((c >= 0x139u && c <= 0x148u) || (c >= 0x179u && c <= 0x17Eu))
            return (c & 1u) ? (unsigned short)(c + 1u) : c;
        return c;
    }
    if (c >= 0x386u && c <= 0x3ABu)
    {
        if (c == 0x386u)
            return 0x3ACu;
        if (c >= 0x388u && c <= 0x38Au)
            return (unsigned short)(c + 37u);
        if (c == 0x38Cu)
            return 0x3CCu;
        if (c == 0x38Eu || c == 0x38Fu)
            return (unsigned short)(c + 63u);
        if (c >= 0x391u && c != 0x3A2u)
            return (unsigned short)(c + 0x20u);
        return c;
    }
    if (c >= 0x400u && c <= 0x52Fu)
    {
        if (c <= 0x40Fu)
            return (unsigned short)(c + 0x50u);
        if (c <= 0x42Fu)
            return (unsigned short)(c + 0x20u);
        if ((c >= 0x460u && c <= 0x481u) || (c >= 0x48Au && c <= 0x4BFu) || c >= 0x4D0u)
            return (c & 1u) ? c : (unsigned short)(c + 1u);
        if (c == 0x4C0u)
            return 0x4CFu;
        if (c >= 0x4C1u && c <= 0x4CEu)
            return (c & 1u) ? (unsigned short)(c + 1u) : c;
        return c;
    }
    if (c >= 0x531u && c <= 0x556u)
        return (unsigned short)(c + 0x30u);
    if ((c >= 0x1E00u && c <= 0x1E95u) || (c >= 0x1EA0u && c <= 0x1EFFu))
        return (c & 1u) ? c : (unsigned short)(c + 1u);
    if (c >= 0xFF21u && c <= 0xFF3Au)
        return (unsigned short)(c + 0x20u);
    return c;
}

/* Case-map one ANSI (Windows-1252) byte. A byte whose mapped form has
 * no 1252 encoding (the micro sign, whose capital is Greek) is
 * returned unchanged, as CharUpperA does. */
static inline char user32_32_acp_upper(char ch)
{
    unsigned char b = (unsigned char)ch;
    (void)user32_32_wide_to_cp1252(user32_32_wide_upper(user32_32_cp1252_to_wide(b)), &b);
    return (char)b;
}

static inline char user32_32_acp_lower(char ch)
{
    unsigned char b = (unsigned char)ch;
    (void)user32_32_wide_to_cp1252(user32_32_wide_lower(user32_32_cp1252_to_wide(b)), &b);
    return (char)b;
}

/* IsCharAlphaW over the blocks the case tables cover: anything with a
 * case mapping is a letter, plus the caseless letters inside those
 * blocks (the two ordinal indicators, sharp s, kra, n-apostrophe and
 * f-hook). */
static inline int user32_32_wide_is_alpha(unsigned short c)
{
    if (user32_32_wide_upper(c) != c || user32_32_wide_lower(c) != c)
        return 1;
    return c == 0xAAu || c == 0xBAu || c == 0xDFu || c == 0x138u || c == 0x149u || c == 0x192u;
}

#endif /* DUETOS_USER32_32_NLS_H */
