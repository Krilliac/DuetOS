/*
 * userland/libs/kernel32_32/kernel32_32_nls.h
 *
 * The pure code-page / collation core of the i386 (PE32) kernel32
 * companion. Freestanding: no libc, no kernel headers, no syscalls —
 * every function below is a total function of its arguments, which is
 * what lets host tests exercise the real conversion and collation
 * logic directly.
 *
 * kernel32_32_nls.c wraps the core exports in the __stdcall ABI the
 * PE32 importer binds to.
 *
 * Code-page model:
 *   - 1:1 Latin-1 / Windows-1252 single-byte <-> UTF-16 code units
 *     (matching GetACP() = 1252 and GetCPInfo() reporting no DBCS lead
 *     bytes).
 *   - Undersized destination buffers: the `*Ex` conversion helpers and
 *     `Duet32LCMapString{A,W}` enforce the strict Win32 contract —
 *     returning 0, setting `*out_error = DUET32_ERROR_INSUFFICIENT_BUFFER`
 *     (122), and reporting the required length via `*out_required`
 *     (never silently truncating). The legacy 4-arg helpers remain
 *     preserved for compatibility with existing callers/tests.
 *   - Case-folding and Latin-1 collation cover both ASCII and the full
 *     Latin-1 Supplement (`U+00C0..U+00FF`, preserving non-letter math
 *     symbols `0x00D7` and `0x00F7`, and pairing `0x00FF` <-> `0x0178`).
 */

#ifndef DUETOS_KERNEL32_32_NLS_H
#define DUETOS_KERNEL32_32_NLS_H

/* CSTR_* return codes for the CompareString family. */
#define DUET32_CSTR_LESS_THAN 1
#define DUET32_CSTR_EQUAL 2
#define DUET32_CSTR_GREATER_THAN 3

/* CompareString dwCmpFlags bits honoured here. */
#define DUET32_NORM_IGNORECASE 0x00000001u
#define DUET32_NORM_IGNORENONSPACE 0x00000002u

/* LCMapString dwMapFlags bits honoured here. */
#define DUET32_LCMAP_LOWERCASE 0x00000100u
#define DUET32_LCMAP_UPPERCASE 0x00000200u
#define DUET32_LCMAP_SORTKEY 0x00000400u

/* Win32 last-error codes reported by the strict *Ex / LCMapString helpers. */
#define DUET32_ERROR_SUCCESS 0u
#define DUET32_ERROR_INVALID_PARAMETER 87u
#define DUET32_ERROR_INSUFFICIENT_BUFFER 122u

/* Measure a possibly-NUL-terminated input the way the Win32 NLS
 * functions do: a negative count means "walk to the NUL and include
 * it in the result", a non-negative count is taken verbatim. */
static inline int Duet32NlsInputLenA(const char* s, int count)
{
    if (count >= 0)
    {
        return count;
    }
    int n = 0;
    while (s[n] != 0)
    {
        ++n;
    }
    return n + 1; /* include the terminator, as Win32 does for -1 */
}

static inline int Duet32NlsInputLenW(const unsigned short* s, int count)
{
    if (count >= 0)
    {
        return count;
    }
    int n = 0;
    while (s[n] != 0)
    {
        ++n;
    }
    return n + 1;
}

/* Fold one UTF-16 code unit to lowercase across ASCII + Latin-1 Supplement
 * (U+00C0..U+00DE excluding U+00D7 multiplication sign, plus U+0178 -> U+00FF). */
static inline unsigned short Duet32FoldLowerW(unsigned short c)
{
    if (c >= (unsigned short)'A' && c <= (unsigned short)'Z')
    {
        return (unsigned short)(c + (unsigned short)('a' - 'A'));
    }
    if (c >= 0x00C0u && c <= 0x00DEu && c != 0x00D7u)
    {
        return (unsigned short)(c + 0x0020u);
    }
    if (c == 0x0178u)
    {
        return 0x00FFu;
    }
    return c;
}

/* Fold one UTF-16 code unit to uppercase across ASCII + Latin-1 Supplement
 * (U+00E0..U+00FE excluding U+00F7 division sign, plus U+00FF -> U+0178). */
static inline unsigned short Duet32FoldUpperW(unsigned short c)
{
    if (c >= (unsigned short)'a' && c <= (unsigned short)'z')
    {
        return (unsigned short)(c - (unsigned short)('a' - 'A'));
    }
    if (c >= 0x00E0u && c <= 0x00FEu && c != 0x00F7u)
    {
        return (unsigned short)(c - 0x0020u);
    }
    if (c == 0x00FFu)
    {
        return 0x0178u;
    }
    return c;
}

/* Map a lowercase Latin-1 Supplement accented letter to its primary ASCII base
 * letter for basic Latin-1 collation (e.g., 'é' -> 'e', 'ñ' -> 'n', 'ö' -> 'o').
 * Non-letter math symbols (0xD7, 0xF7) and non-Latin-1 code units pass through. */
static inline unsigned short Duet32Latin1BaseChar(unsigned short c)
{
    const unsigned short lc = Duet32FoldLowerW(c);
    if (lc >= 0x00E0u && lc <= 0x00E5u)
    {
        return (unsigned short)'a';
    }
    if (lc == 0x00E6u)
    {
        return (unsigned short)'a';
    }
    if (lc == 0x00E7u)
    {
        return (unsigned short)'c';
    }
    if (lc >= 0x00E8u && lc <= 0x00EBu)
    {
        return (unsigned short)'e';
    }
    if (lc >= 0x00ECu && lc <= 0x00EFu)
    {
        return (unsigned short)'i';
    }
    if (lc == 0x00F0u)
    {
        return (unsigned short)'d';
    }
    if (lc == 0x00F1u)
    {
        return (unsigned short)'n';
    }
    if ((lc >= 0x00F2u && lc <= 0x00F6u) || lc == 0x00F8u)
    {
        return (unsigned short)'o';
    }
    if (lc >= 0x00F9u && lc <= 0x00FCu)
    {
        return (unsigned short)'u';
    }
    if (lc == 0x00FDu || lc == 0x00FFu)
    {
        return (unsigned short)'y';
    }
    if (lc == 0x00DFu)
    {
        return (unsigned short)'s';
    }
    return lc;
}

/* Strict Win32 MultiByteToWideChar core with ERROR_INSUFFICIENT_BUFFER
 * handling and required-length reporting:
 *   - Size query (`dst == NULL || dst_cap == 0`): writes nothing, sets
 *     `*out_required = in_len`, `*out_error = DUET32_ERROR_SUCCESS`, returns `in_len`.
 *   - Undersized non-zero destination (`0 < dst_cap < in_len`): does NOT
 *     truncate-claim success; sets `*out_required = in_len`,
 *     `*out_error = DUET32_ERROR_INSUFFICIENT_BUFFER`, returns `0`.
 *   - Sufficient destination (`dst_cap >= in_len`): converts all `in_len` units,
 *     sets `*out_required = in_len`, `*out_error = DUET32_ERROR_SUCCESS`, returns `in_len`. */
static inline int Duet32MultiByteToWideCharEx(const char* src, int src_len, unsigned short* dst, int dst_cap,
                                              int* out_required, unsigned int* out_error)
{
    if (out_required != (int*)0)
    {
        *out_required = 0;
    }
    if (out_error != (unsigned int*)0)
    {
        *out_error = DUET32_ERROR_SUCCESS;
    }
    if (src == (const char*)0 || dst_cap < 0)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int in_len = Duet32NlsInputLenA(src, src_len);
    if (out_required != (int*)0)
    {
        *out_required = in_len;
    }
    if (dst_cap == 0 || dst == (unsigned short*)0)
    {
        return in_len;
    }
    if (dst_cap < in_len)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INSUFFICIENT_BUFFER;
        }
        return 0;
    }
    for (int i = 0; i < in_len; ++i)
    {
        dst[i] = (unsigned short)(unsigned char)src[i];
    }
    return in_len;
}

/* Strict Win32 WideCharToMultiByte core with ERROR_INSUFFICIENT_BUFFER
 * handling and required-length reporting. */
static inline int Duet32WideCharToMultiByteEx(const unsigned short* src, int src_len, char* dst, int dst_cap,
                                              int* out_required, unsigned int* out_error)
{
    if (out_required != (int*)0)
    {
        *out_required = 0;
    }
    if (out_error != (unsigned int*)0)
    {
        *out_error = DUET32_ERROR_SUCCESS;
    }
    if (src == (const unsigned short*)0 || dst_cap < 0)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int in_len = Duet32NlsInputLenW(src, src_len);
    if (out_required != (int*)0)
    {
        *out_required = in_len;
    }
    if (dst_cap == 0 || dst == (char*)0)
    {
        return in_len;
    }
    if (dst_cap < in_len)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INSUFFICIENT_BUFFER;
        }
        return 0;
    }
    for (int i = 0; i < in_len; ++i)
    {
        dst[i] = (char)(src[i] & 0xFFu);
    }
    return in_len;
}

/* Legacy 4-argument MultiByteToWideChar compatibility wrapper preserved for
 * existing callers and host tests (`test_kernel32_32_nls.cpp`). */
static inline int Duet32MultiByteToWideChar(const char* src, int src_len, unsigned short* dst, int dst_cap)
{
    if (src == (const char*)0)
    {
        return 0;
    }
    const int in_len = Duet32NlsInputLenA(src, src_len);
    if (dst_cap == 0 || dst == (unsigned short*)0)
    {
        return in_len;
    }
    const int copy = in_len < dst_cap ? in_len : dst_cap;
    for (int i = 0; i < copy; ++i)
    {
        dst[i] = (unsigned short)(unsigned char)src[i];
    }
    return copy;
}

/* Legacy 4-argument WideCharToMultiByte compatibility wrapper. */
static inline int Duet32WideCharToMultiByte(const unsigned short* src, int src_len, char* dst, int dst_cap)
{
    if (src == (const unsigned short*)0)
    {
        return 0;
    }
    const int in_len = Duet32NlsInputLenW(src, src_len);
    if (dst_cap == 0 || dst == (char*)0)
    {
        return in_len;
    }
    const int copy = in_len < dst_cap ? in_len : dst_cap;
    for (int i = 0; i < copy; ++i)
    {
        dst[i] = (char)(src[i] & 0xFFu);
    }
    return copy;
}

/* LCMapStringW core with ASCII + Latin-1 Supplement case mapping, sort-key
 * projection, and strict ERROR_INSUFFICIENT_BUFFER + required-length reporting. */
static inline int Duet32LCMapStringW(unsigned int map_flags, const unsigned short* src, int src_len,
                                     unsigned short* dst, int dst_cap, int* out_required, unsigned int* out_error)
{
    if (out_required != (int*)0)
    {
        *out_required = 0;
    }
    if (out_error != (unsigned int*)0)
    {
        *out_error = DUET32_ERROR_SUCCESS;
    }
    if (src == (const unsigned short*)0 || dst_cap < 0)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int want_lower = (map_flags & DUET32_LCMAP_LOWERCASE) != 0u;
    const int want_upper = (map_flags & DUET32_LCMAP_UPPERCASE) != 0u;
    const int want_sortkey = (map_flags & DUET32_LCMAP_SORTKEY) != 0u;
    if (want_lower && want_upper)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int in_len = Duet32NlsInputLenW(src, src_len);
    if (out_required != (int*)0)
    {
        *out_required = in_len;
    }
    if (dst_cap == 0 || dst == (unsigned short*)0)
    {
        return in_len;
    }
    if (dst_cap < in_len)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INSUFFICIENT_BUFFER;
        }
        return 0;
    }
    for (int i = 0; i < in_len; ++i)
    {
        unsigned short ch = src[i];
        if (want_sortkey)
        {
            ch = Duet32Latin1BaseChar(ch);
        }
        else if (want_lower)
        {
            ch = Duet32FoldLowerW(ch);
        }
        else if (want_upper)
        {
            ch = Duet32FoldUpperW(ch);
        }
        dst[i] = ch;
    }
    return in_len;
}

/* Narrow Latin-1 LCMapStringA core with strict ERROR_INSUFFICIENT_BUFFER
 * handling and required-length reporting. */
static inline int Duet32LCMapStringA(unsigned int map_flags, const char* src, int src_len, char* dst, int dst_cap,
                                     int* out_required, unsigned int* out_error)
{
    if (out_required != (int*)0)
    {
        *out_required = 0;
    }
    if (out_error != (unsigned int*)0)
    {
        *out_error = DUET32_ERROR_SUCCESS;
    }
    if (src == (const char*)0 || dst_cap < 0)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int want_lower = (map_flags & DUET32_LCMAP_LOWERCASE) != 0u;
    const int want_upper = (map_flags & DUET32_LCMAP_UPPERCASE) != 0u;
    const int want_sortkey = (map_flags & DUET32_LCMAP_SORTKEY) != 0u;
    if (want_lower && want_upper)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    const int in_len = Duet32NlsInputLenA(src, src_len);
    if (out_required != (int*)0)
    {
        *out_required = in_len;
    }
    if (dst_cap == 0 || dst == (char*)0)
    {
        return in_len;
    }
    if (dst_cap < in_len)
    {
        if (out_error != (unsigned int*)0)
        {
            *out_error = DUET32_ERROR_INSUFFICIENT_BUFFER;
        }
        return 0;
    }
    for (int i = 0; i < in_len; ++i)
    {
        unsigned short ch = (unsigned short)(unsigned char)src[i];
        if (want_sortkey)
        {
            ch = Duet32Latin1BaseChar(ch);
        }
        else if (want_lower)
        {
            ch = Duet32FoldLowerW(ch);
        }
        else if (want_upper)
        {
            ch = Duet32FoldUpperW(ch);
            if (ch > 0x00FFu)
            {
                ch = (unsigned short)(unsigned char)src[i];
            }
        }
        dst[i] = (char)(ch & 0xFFu);
    }
    return in_len;
}

/* UTF-16 string comparison with full ASCII + Latin-1 Supplement case folding
 * (`DUET32_NORM_IGNORECASE`) and optional diacritic folding
 * (`DUET32_NORM_IGNORENONSPACE`). Returns a CSTR_* code, or 0 on invalid args. */
static inline int Duet32CompareStringW(unsigned int flags, const unsigned short* a, int a_len, const unsigned short* b,
                                       int b_len)
{
    if (a == (const unsigned short*)0 || b == (const unsigned short*)0)
    {
        return 0;
    }
    int n1 = a_len;
    if (n1 < 0)
    {
        n1 = 0;
        while (a[n1] != 0)
        {
            ++n1;
        }
    }
    int n2 = b_len;
    if (n2 < 0)
    {
        n2 = 0;
        while (b[n2] != 0)
        {
            ++n2;
        }
    }
    const int n = n1 < n2 ? n1 : n2;
    const int fold = (flags & DUET32_NORM_IGNORECASE) != 0u;
    const int ignore_diacritics = (flags & DUET32_NORM_IGNORENONSPACE) != 0u;
    for (int i = 0; i < n; ++i)
    {
        unsigned short x = a[i];
        unsigned short y = b[i];
        if (ignore_diacritics)
        {
            x = Duet32Latin1BaseChar(x);
            y = Duet32Latin1BaseChar(y);
        }
        else if (fold)
        {
            x = Duet32FoldLowerW(x);
            y = Duet32FoldLowerW(y);
        }
        if (x < y)
        {
            return DUET32_CSTR_LESS_THAN;
        }
        if (x > y)
        {
            return DUET32_CSTR_GREATER_THAN;
        }
    }
    if (n1 < n2)
    {
        return DUET32_CSTR_LESS_THAN;
    }
    if (n1 > n2)
    {
        return DUET32_CSTR_GREATER_THAN;
    }
    return DUET32_CSTR_EQUAL;
}

/* Two-pass Latin-1 collation (primary base letter, then secondary exact
 * folded code unit) so accented Latin-1 words sort next to their ASCII base
 * letters (e.g., "éclair" < "far") while keeping deterministic ordering. */
static inline int Duet32CompareStringLatin1W(unsigned int flags, const unsigned short* a, int a_len,
                                             const unsigned short* b, int b_len)
{
    if (a == (const unsigned short*)0 || b == (const unsigned short*)0)
    {
        return 0;
    }
    int n1 = a_len;
    if (n1 < 0)
    {
        n1 = 0;
        while (a[n1] != 0)
        {
            ++n1;
        }
    }
    int n2 = b_len;
    if (n2 < 0)
    {
        n2 = 0;
        while (b[n2] != 0)
        {
            ++n2;
        }
    }
    const int n = n1 < n2 ? n1 : n2;
    const int fold = (flags & DUET32_NORM_IGNORECASE) != 0u;
    const int ignore_diacritics = (flags & DUET32_NORM_IGNORENONSPACE) != 0u;

    /* Pass 1: primary Latin-1 base-character weight. */
    for (int i = 0; i < n; ++i)
    {
        const unsigned short bx = Duet32Latin1BaseChar(a[i]);
        const unsigned short by = Duet32Latin1BaseChar(b[i]);
        if (bx < by)
        {
            return DUET32_CSTR_LESS_THAN;
        }
        if (bx > by)
        {
            return DUET32_CSTR_GREATER_THAN;
        }
    }
    if (n1 < n2)
    {
        return DUET32_CSTR_LESS_THAN;
    }
    if (n1 > n2)
    {
        return DUET32_CSTR_GREATER_THAN;
    }
    if (ignore_diacritics)
    {
        return DUET32_CSTR_EQUAL;
    }

    /* Pass 2: secondary tie-break (diacritic / case when case-sensitive). */
    for (int i = 0; i < n; ++i)
    {
        const unsigned short sx = fold ? Duet32FoldLowerW(a[i]) : a[i];
        const unsigned short sy = fold ? Duet32FoldLowerW(b[i]) : b[i];
        if (sx < sy)
        {
            return DUET32_CSTR_LESS_THAN;
        }
        if (sx > sy)
        {
            return DUET32_CSTR_GREATER_THAN;
        }
    }
    return DUET32_CSTR_EQUAL;
}

/* Narrow Latin-1 CompareStringA core matching Duet32CompareStringW. */
static inline int Duet32CompareStringA(unsigned int flags, const char* a, int a_len, const char* b, int b_len)
{
    if (a == (const char*)0 || b == (const char*)0)
    {
        return 0;
    }
    int n1 = a_len;
    if (n1 < 0)
    {
        n1 = 0;
        while (a[n1] != 0)
        {
            ++n1;
        }
    }
    int n2 = b_len;
    if (n2 < 0)
    {
        n2 = 0;
        while (b[n2] != 0)
        {
            ++n2;
        }
    }
    const int n = n1 < n2 ? n1 : n2;
    const int fold = (flags & DUET32_NORM_IGNORECASE) != 0u;
    const int ignore_diacritics = (flags & DUET32_NORM_IGNORENONSPACE) != 0u;
    for (int i = 0; i < n; ++i)
    {
        unsigned short x = (unsigned short)(unsigned char)a[i];
        unsigned short y = (unsigned short)(unsigned char)b[i];
        if (ignore_diacritics)
        {
            x = Duet32Latin1BaseChar(x);
            y = Duet32Latin1BaseChar(y);
        }
        else if (fold)
        {
            x = Duet32FoldLowerW(x);
            y = Duet32FoldLowerW(y);
        }
        if (x < y)
        {
            return DUET32_CSTR_LESS_THAN;
        }
        if (x > y)
        {
            return DUET32_CSTR_GREATER_THAN;
        }
    }
    if (n1 < n2)
    {
        return DUET32_CSTR_LESS_THAN;
    }
    if (n1 > n2)
    {
        return DUET32_CSTR_GREATER_THAN;
    }
    return DUET32_CSTR_EQUAL;
}

#endif /* DUETOS_KERNEL32_32_NLS_H */
