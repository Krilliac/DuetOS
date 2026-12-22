/* The %s precision as every printf of the Win32 DLLs must apply it, run by
 * the tests of msvcrt, ucrtbase, their 32-bit twins and wsprintf.
 *
 * `%.*s` and `%.8s` print a field that need not be NUL-terminated (a PE
 * section name, a slice of a buffer), so a formatter may not read past the
 * precision either: each field is a heap block of exactly its size, which
 * AddressSanitizer guards, and the output has canaries behind it.
 *
 * Define CRTP_EXPECT(cond, format) before including this. C and C++. */
#ifndef DUETOS_CRT_STRING_PRECISION_CASES_H
#define DUETOS_CRT_STRING_PRECISION_CASES_H

#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef int (*CrtpNarrowFn)(char* out, int cap, const char* fmt, ...);
typedef int (*CrtpWideFn)(unsigned short* out, int cap, const unsigned short* fmt, ...);

enum
{
    CRTP_STAR = 1,     /* '*' is part of the format language (not in wsprintf) */
    CRTP_NUL_TEXT = 2, /* a NULL string prints as "(null)" */
};

#define CRTP_CAP 200

#define CRTP_NARROW(expect, fmt, ...)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        const char* want = expect;                                                                                     \
        memset(out, '#', sizeof(out));                                                                                 \
        const int n = fn(out, CRTP_CAP, fmt, __VA_ARGS__);                                                             \
        CRTP_EXPECT(n == (int)strlen(want) && strcmp(out, want) == 0 && out[strlen(want) + 1] == '#', fmt);            \
    } while (0)

/* `text` is the block ".textbss" without a NUL, `wide` the same in UTF-16. */
static void crtp_narrow_cases(CrtpNarrowFn fn, int flags)
{
    char out[CRTP_CAP + 1];
    char* text = (char*)malloc(8);
    unsigned short* wide = (unsigned short*)malloc(16);
    memcpy(text, ".textbss", 8);
    for (int i = 0; i < 8; ++i)
        wide[i] = (unsigned short)text[i];

    CRTP_NARROW(".textbss", "%.8s", text);
    CRTP_NARROW(".tex", "%.4s", text);
    CRTP_NARROW("  .textbss|", "%10.8s|", text);
    CRTP_NARROW(".textbss  |", "%-10.8s|", text);
    CRTP_NARROW("[]", "[%.0s]", text);
    CRTP_NARROW("[]", "[%.s]", text);
    CRTP_NARROW("[   ]", "[%3.0s]", text);
    CRTP_NARROW("abc", "%.8s", "abc");
    CRTP_NARROW("abc", "%.99999999999s", "abc");
    CRTP_NARROW(".text/7", "%.5s/%d", text, 7);
    CRTP_NARROW(".tex", "%.4hs", text);
    CRTP_NARROW(".tex", "%.4hS", text);
    CRTP_NARROW(".textbss", "%.8ls", wide);
    CRTP_NARROW(".textbss", "%.8S", wide);
    CRTP_NARROW(".tex", "%.4ws", wide);
    CRTP_NARROW(".tex/7", "%.4lS/%d", wide, 7);
    CRTP_NARROW("  .tex", "%6.4ls", wide);
    if (flags & CRTP_NUL_TEXT)
    {
        CRTP_NARROW("(nu", "%.3s", (const char*)0);
        CRTP_NARROW("(nu", "%.3ls", (const unsigned short*)0);
    }
    if (flags & CRTP_STAR)
    {
        CRTP_NARROW(".textbss", "%.*s", 8, text);
        CRTP_NARROW("[]", "[%.*s]", 0, text);
        CRTP_NARROW("abc", "%.*s", -1, "abc");
        CRTP_NARROW("abc", "%.*s", INT_MIN, "abc");
        CRTP_NARROW("abc", "%.*s", INT_MAX, "abc");
        CRTP_NARROW(".textbss  |", "%-10.*s|", 8, text);
        CRTP_NARROW("  .tex|", "%*.*s|", 6, 4, text);
        CRTP_NARROW(".tex  |", "%*.*s|", -6, 4, text);
        CRTP_NARROW(".textbss", "%.*ls", 8, wide);
        CRTP_NARROW("abc/7", "%.*s/%d", -1, "abc", 7);
        /* No signed overflow in the padding of the widest fields. */
        (void)fn(out, CRTP_CAP, "%.*d", INT_MAX, -5);
        (void)fn(out, CRTP_CAP, "%*.*x", INT_MIN, INT_MAX, 5u);
    }
    /* An integer's precision is its least number of digits. */
    CRTP_NARROW("005 -005", "%.3d %.3d", 5, -5);
    CRTP_NARROW("00be 00BE", "%.4x %.4X", 0xBEu, 0xBEu);
    CRTP_NARROW("  005|12345", "%5.3d|%.3u", 5, 12345u);
    CRTP_NARROW("005  |", "%-5.3d|", 5);
    CRTP_NARROW("  005", "%05.3d", 5);
    CRTP_NARROW("[]", "[%.0d]", 0);
    CRTP_NARROW("00042 -0042 42   |", "%05d %05d %-5d|", 42, -42, 42);
    free(text);
    free(wide);
}

static int crtp_same(const unsigned short* got, const char* want)
{
    size_t i = 0;
    for (; want[i]; ++i)
        if (got[i] != (unsigned char)want[i])
            return 0;
    return got[i] == 0 && got[i + 1] == 0x2323;
}

#define CRTP_WIDE(expect, fmt, ...)                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        const char* want = expect;                                                                                     \
        memset(out, '#', sizeof(out));                                                                                 \
        for (size_t i = 0; i <= strlen(fmt); ++i)                                                                      \
            wfmt[i] = (unsigned char)fmt[i];                                                                           \
        const int n = fn(out, CRTP_CAP, wfmt, __VA_ARGS__);                                                            \
        CRTP_EXPECT(n == (int)strlen(want) && crtp_same(out, want), "wide " fmt);                                      \
    } while (0)

static void crtp_wide_cases(CrtpWideFn fn, int flags)
{
    static const unsigned short abc[] = {'a', 'b', 'c', 0};
    unsigned short out[CRTP_CAP + 2];
    unsigned short wfmt[40];
    char* text = (char*)malloc(8);
    unsigned short* wide = (unsigned short*)malloc(16);
    memcpy(text, ".textbss", 8);
    for (int i = 0; i < 8; ++i)
        wide[i] = (unsigned short)text[i];

    CRTP_WIDE(".textbss", "%.8s", wide);
    CRTP_WIDE("  .tex|", "%6.4s|", wide);
    CRTP_WIDE(".tex  |", "%-6.4s|", wide);
    CRTP_WIDE("[]", "[%.0s]", wide);
    CRTP_WIDE("abc", "%.8s", abc);
    CRTP_WIDE(".textbss", "%.8ls", wide);
    CRTP_WIDE(".tex", "%.4ws", wide);
    CRTP_WIDE(".tex/7", "%.4lS/%d", wide, 7);
    CRTP_WIDE(".textbss", "%.8hs", text);
    CRTP_WIDE(".textbss", "%.8S", text);
    CRTP_WIDE(".tex/7", "%.4hS/%d", text, 7);
    if (flags & CRTP_NUL_TEXT)
        CRTP_WIDE("(nu", "%.3s", (const unsigned short*)0);
    if (flags & CRTP_STAR)
    {
        CRTP_WIDE(".textbss", "%.*s", 8, wide);
        CRTP_WIDE("[]", "[%.*s]", 0, wide);
        CRTP_WIDE("abc", "%.*s", -1, abc);
        CRTP_WIDE(".tex  |", "%*.*s|", -6, 4, wide);
        CRTP_WIDE(".textbss", "%.*S", 8, text);
    }
    CRTP_WIDE("005 -005", "%.3d %.3d", 5, -5);
    CRTP_WIDE("  005|00BE", "%5.3d|%.4X", 5, 0xBEu);
    /* Eight UTF-16 units that are four characters: the field ends after them. */
    for (int i = 0; i < 8; ++i)
        wide[i] = (i & 1) ? 0xDE00 : 0xD83D;
    static const unsigned short fmt8[] = {'%', '.', '8', 's', 0};
    static const unsigned short fmt7[] = {'%', '.', '7', 's', 0};
    (void)fn(out, CRTP_CAP, fmt8, wide);
    (void)fn(out, CRTP_CAP, fmt7, wide + 1);
    free(text);
    free(wide);
}

#endif /* DUETOS_CRT_STRING_PRECISION_CASES_H */
