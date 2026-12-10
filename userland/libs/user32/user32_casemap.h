/*
 * userland/libs/user32/user32_casemap.h
 *
 * Unicode simple case mapping and letter classification for user32's
 * CharUpper / CharLower / CharUpperBuff / CharLowerBuff / IsCharUpper /
 * IsCharLower / IsCharAlpha family. Shared by the PE32+ DLL
 * (user32.c) and the PE32 DLL (user32_32), and exercised on the host by
 * tests/host/test_user32_casemap.cpp.
 *
 * The data is user32_casemap_tbl.h, generated from Python's
 * `unicodedata` by tools/build/gen-user32-casemap.py. It is the SIMPLE
 * mapping (one code point to one code point): one-to-many mappings
 * (sharp s -> "SS") are deliberately not expanded, because every API
 * built on this converts in place and cannot grow the string. That is
 * also what Windows' own CharUpper does.
 *
 * Supplementary-plane letters (Deseret, Osage, Old Hungarian, Warang
 * Citi, Adlam, ...) are reached through surrogate pairs: the buffer
 * walkers below combine a well-formed pair, map the code point, and
 * write the pair back. A mapping never crosses the BMP boundary, so a
 * pair stays a pair and the string length never changes.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments and the const tables. Nothing allocates. Lookup is a
 * binary search over at most ~200 ranges (8 probes, no branches on
 * data-dependent indices beyond the search itself); ASCII takes a
 * two-compare fast path and never touches the table.
 */
#pragma once

#include "user32_casemap_tbl.h"

static inline unsigned int user32_case_map16(const User32CaseRange16* tbl, unsigned int count, unsigned int c)
{
    unsigned int lo = 0u;
    unsigned int hi = count;
    while (lo < hi)
    {
        const unsigned int mid = lo + (hi - lo) / 2u;
        if (tbl[mid].first <= c)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo == 0u)
        return c;
    {
        const User32CaseRange16* r = &tbl[lo - 1u];
        if (c > r->last || ((c - r->first) % r->stride) != 0u)
            return c;
        return (c + r->delta) & 0xFFFFu;
    }
}

static inline unsigned int user32_case_map32(const User32CaseRange32* tbl, unsigned int count, unsigned int c)
{
    unsigned int lo = 0u;
    unsigned int hi = count;
    while (lo < hi)
    {
        const unsigned int mid = lo + (hi - lo) / 2u;
        if (tbl[mid].first <= c)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo == 0u)
        return c;
    {
        const User32CaseRange32* r = &tbl[lo - 1u];
        if (c > r->last || ((c - r->first) % r->stride) != 0u)
            return c;
        return (unsigned int)((int)c + r->delta);
    }
}

static inline int user32_class_has16(const User32ClassRange16* tbl, unsigned int count, unsigned int c)
{
    unsigned int lo = 0u;
    unsigned int hi = count;
    while (lo < hi)
    {
        const unsigned int mid = lo + (hi - lo) / 2u;
        if (tbl[mid].first <= c)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo == 0u)
        return 0;
    {
        const User32ClassRange16* r = &tbl[lo - 1u];
        return c <= r->last && ((c - r->first) % r->stride) == 0u;
    }
}

/* Simple upper-case mapping of one code point (0..0x10FFFF). Anything
 * without a mapping -- including surrogates and values past the last
 * plane -- comes back unchanged. */
static inline unsigned int user32_case_upper_cp(unsigned int cp)
{
    if (cp < 0x80u)
        return (cp >= 'a' && cp <= 'z') ? cp - 32u : cp;
    if (cp < 0x10000u)
        return user32_case_map16(user32_case_upper_bmp, USER32_CASE_UPPER_BMP_COUNT, cp);
    return user32_case_map32(user32_case_upper_sup, USER32_CASE_UPPER_SUP_COUNT, cp);
}

static inline unsigned int user32_case_lower_cp(unsigned int cp)
{
    if (cp < 0x80u)
        return (cp >= 'A' && cp <= 'Z') ? cp + 32u : cp;
    if (cp < 0x10000u)
        return user32_case_map16(user32_case_lower_bmp, USER32_CASE_LOWER_BMP_COUNT, cp);
    return user32_case_map32(user32_case_lower_sup, USER32_CASE_LOWER_SUP_COUNT, cp);
}

/* One UTF-16 code unit. A lone surrogate half has no mapping. */
static inline unsigned short user32_case_upper_unit(unsigned short c)
{
    return (unsigned short)user32_case_upper_cp(c);
}

static inline unsigned short user32_case_lower_unit(unsigned short c)
{
    return (unsigned short)user32_case_lower_cp(c);
}

/* Letter classes of one UTF-16 code unit: Lu + Lt, Ll, and every L*
 * general category. Surrogate halves are in none of them. */
static inline int user32_case_is_upper_unit(unsigned short c)
{
    if (c < 0x80u)
        return c >= 'A' && c <= 'Z';
    return user32_class_has16(user32_class_upper, USER32_CLASS_UPPER_COUNT, c);
}

static inline int user32_case_is_lower_unit(unsigned short c)
{
    if (c < 0x80u)
        return c >= 'a' && c <= 'z';
    return user32_class_has16(user32_class_lower, USER32_CLASS_LOWER_COUNT, c);
}

static inline int user32_case_is_alpha_unit(unsigned short c)
{
    if (c < 0x80u)
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    return user32_class_has16(user32_class_alpha, USER32_CLASS_ALPHA_COUNT, c);
}

/* ------------------------------------------------------------------
 * ANSI (Windows-1252) entry points: CharUpperA / CharLowerA /
 * IsCharUpperA / IsCharLowerA / IsCharAlphaA work on single bytes of
 * the process code page, which on DuetOS is 1252.
 * ------------------------------------------------------------------ */

/* Windows-1252 0x80..0x9F -> Unicode (0 = unassigned). Outside that
 * block the byte value is the code point. */
static const unsigned short user32_case_cp1252_c1[32] = {
    0x20AC, 0x0000, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0x0000, 0x017D, 0x0000, 0x0000, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x0000, 0x017E, 0x0178,
};

static inline unsigned int user32_case_ansi_to_cp(unsigned char b)
{
    if (b >= 0x80u && b < 0xA0u)
        return user32_case_cp1252_c1[b - 0x80u];
    return b;
}

/* The Windows-1252 byte for `cp`, or -1 when the code page has none. */
static inline int user32_case_cp_to_ansi(unsigned int cp)
{
    unsigned int i;
    if (cp < 0x80u || (cp >= 0xA0u && cp <= 0xFFu))
        return (int)cp;
    for (i = 0u; i < 32u; ++i)
    {
        if (user32_case_cp1252_c1[i] == cp && cp != 0u)
            return (int)(0x80u + i);
    }
    return -1;
}

/* A byte whose mapping does not exist in the code page (micro sign,
 * sharp s, florin, ...) is returned unchanged, as Windows does. */
static inline unsigned char user32_case_ansi_upper(unsigned char b)
{
    const unsigned int cp = user32_case_ansi_to_cp(b);
    const int m = cp ? user32_case_cp_to_ansi(user32_case_upper_cp(cp)) : -1;
    return (m < 0) ? b : (unsigned char)m;
}

static inline unsigned char user32_case_ansi_lower(unsigned char b)
{
    const unsigned int cp = user32_case_ansi_to_cp(b);
    const int m = cp ? user32_case_cp_to_ansi(user32_case_lower_cp(cp)) : -1;
    return (m < 0) ? b : (unsigned char)m;
}

static inline int user32_case_ansi_is_upper(unsigned char b)
{
    return user32_case_is_upper_unit((unsigned short)user32_case_ansi_to_cp(b));
}

static inline int user32_case_ansi_is_lower(unsigned char b)
{
    return user32_case_is_lower_unit((unsigned short)user32_case_ansi_to_cp(b));
}

static inline int user32_case_ansi_is_alpha(unsigned char b)
{
    return user32_case_is_alpha_unit((unsigned short)user32_case_ansi_to_cp(b));
}

/* Case-map `len` UTF-16 code units in place. A high surrogate followed
 * (inside the buffer) by a low surrogate is mapped as one code point;
 * an unpaired half is left alone. `upper` selects the direction. */
static inline void user32_case_map_buffer(unsigned short* s, unsigned int len, int upper)
{
    unsigned int i = 0u;
    while (i < len)
    {
        const unsigned int c = s[i];
        if (c >= 0xD800u && c <= 0xDBFFu && i + 1u < len && s[i + 1u] >= 0xDC00u && s[i + 1u] <= 0xDFFFu)
        {
            const unsigned int cp = 0x10000u + ((c - 0xD800u) << 10) + ((unsigned int)s[i + 1u] - 0xDC00u);
            const unsigned int m = upper ? user32_case_upper_cp(cp) : user32_case_lower_cp(cp);
            if (m != cp && m >= 0x10000u && m <= 0x10FFFFu)
            {
                s[i] = (unsigned short)(0xD800u + ((m - 0x10000u) >> 10));
                s[i + 1u] = (unsigned short)(0xDC00u + ((m - 0x10000u) & 0x3FFu));
            }
            i += 2u;
            continue;
        }
        s[i] = (unsigned short)(upper ? user32_case_upper_cp(c) : user32_case_lower_cp(c));
        ++i;
    }
}

/* Case-map a NUL-terminated UTF-16 string in place. */
static inline void user32_case_map_string(unsigned short* s, int upper)
{
    unsigned int len = 0u;
    if (!s)
        return;
    while (s[len] != 0u)
        ++len;
    user32_case_map_buffer(s, len, upper);
}
