/*
 * userland/libs/user32/user32_clip_impl.h
 *
 * Clipboard text for user32.dll and its 32-bit companion. The kernel stores
 * one system-wide text as UTF-8 (SYS_WIN_CLIP_SET_TEXT / _GET_TEXT); this
 * file converts it to and from the two Win32 text formats, CF_TEXT (code
 * page 1252) and CF_UNICODETEXT (UTF-16), and offers both whichever one was
 * stored, as Windows does.
 *
 * The including DLL defines these before the include (its syscall ABI and
 * heap differ):
 *   static int   user32_clip_sys_set(const char* utf8);              > 0 ok
 *   static int   user32_clip_sys_get(char* dst, unsigned cap);       length;
 *                (NULL, 0) asks for the length only; <= 0 empty or refused
 *   static void* user32_clip_heap_alloc(unsigned bytes);
 *   static void  user32_clip_heap_free(void* p);
 *
 * Ownership / threading: a block handed out by GetClipboardData belongs to
 * user32 and lives until the next GetClipboardData of the same format in
 * the process; the exchange that replaces it is atomic, so two threads
 * reading at once cannot free the same block twice.
 */
#ifndef DUETOS_USER32_CLIP_IMPL_H
#define DUETOS_USER32_CLIP_IMPL_H

#include "../user32_32/user32_32_nls.h"

#define USER32_CF_TEXT 1u
#define USER32_CF_UNICODETEXT 13u

/* kClipboardUtf8Max in kernel/drivers/video/clipboard_utf8.h (NUL included). */
#define USER32_CLIP_UTF8_MAX 32768u
#define USER32_CLIP_TOO_LONG 0xFFFFFFFFu

/* A refused syscall is negative; as a SHORT its bit 15 would read "down". */
static inline short user32_keystate_from_syscall(long long rv)
{
    return (rv < 0) ? (short)0 : (short)rv;
}

/* Append one code point. Returns the new length, or TOO_LONG when it plus
 * the terminator does not fit. */
static unsigned user32_clip_put(char* out, unsigned at, unsigned cap, unsigned cp)
{
    unsigned char b[4];
    unsigned n, i;
    if (cp < 0x80u)
    {
        b[0] = (unsigned char)cp;
        n = 1u;
    }
    else if (cp < 0x800u)
    {
        b[0] = (unsigned char)(0xC0u | (cp >> 6));
        b[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
        n = 2u;
    }
    else if (cp < 0x10000u)
    {
        b[0] = (unsigned char)(0xE0u | (cp >> 12));
        b[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        b[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
        n = 3u;
    }
    else
    {
        b[0] = (unsigned char)(0xF0u | (cp >> 18));
        b[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
        b[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        b[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
        n = 4u;
    }
    if (at + n + 1u > cap)
        return USER32_CLIP_TOO_LONG;
    for (i = 0; i < n; ++i)
        out[at + i] = (char)b[i];
    return at + n;
}

/* Text of either format -> NUL-terminated UTF-8. A lone surrogate becomes
 * U+FFFD. Returns the length, or TOO_LONG. */
static unsigned user32_clip_encode(unsigned fmt, const void* text, char* out, unsigned cap)
{
    const unsigned short* w = (const unsigned short*)text;
    const unsigned char* a = (const unsigned char*)text;
    unsigned at = 0, i = 0;
    for (;;)
    {
        unsigned cp = (fmt == USER32_CF_UNICODETEXT) ? w[i] : user32_32_cp1252_to_wide(a[i]);
        if (cp == 0u)
            break;
        ++i;
        if (cp >= 0xD800u && cp <= 0xDFFFu)
        {
            const unsigned lo = (cp < 0xDC00u) ? w[i] : 0u;
            if (lo >= 0xDC00u && lo <= 0xDFFFu)
            {
                cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                ++i;
            }
            else
            {
                cp = 0xFFFDu;
            }
        }
        at = user32_clip_put(out, at, cap, cp);
        if (at == USER32_CLIP_TOO_LONG)
            return at;
    }
    out[at] = '\0';
    return at;
}

/* Decode one code point at *s and advance past it. Malformed input yields
 * U+FFFD and moves one byte, so the terminator is never stepped over. */
static unsigned user32_clip_next(const unsigned char** s)
{
    const unsigned char* p = *s;
    unsigned cp = p[0], n, i, lowest;
    if (cp < 0x80u)
    {
        *s = p + 1;
        return cp;
    }
    if (cp >= 0xC2u && cp <= 0xDFu)
    {
        cp &= 0x1Fu;
        n = 1u;
        lowest = 0x80u;
    }
    else if ((cp & 0xF0u) == 0xE0u)
    {
        cp &= 0x0Fu;
        n = 2u;
        lowest = 0x800u;
    }
    else if (cp >= 0xF0u && cp <= 0xF4u)
    {
        cp &= 0x07u;
        n = 3u;
        lowest = 0x10000u;
    }
    else
    {
        *s = p + 1;
        return 0xFFFDu;
    }
    for (i = 1u; i <= n; ++i)
    {
        if ((p[i] & 0xC0u) != 0x80u)
        {
            *s = p + 1;
            return 0xFFFDu;
        }
        cp = (cp << 6) | (p[i] & 0x3Fu);
    }
    if (cp < lowest || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu))
    {
        *s = p + 1;
        return 0xFFFDu;
    }
    *s = p + n + 1u;
    return cp;
}

/* UTF-8 -> the requested format. `out` holds one unit per input byte plus
 * the terminator, which is always enough. */
static void user32_clip_decode(unsigned fmt, const char* utf8, void* out)
{
    unsigned short* w = (unsigned short*)out;
    char* a = (char*)out;
    const unsigned char* s = (const unsigned char*)utf8;
    unsigned at = 0;
    while (*s != 0u)
    {
        const unsigned cp = user32_clip_next(&s);
        unsigned short unit[2];
        unsigned n = 1u, i;
        unit[0] = (unsigned short)cp;
        if (cp >= 0x10000u)
        {
            unit[0] = (unsigned short)(0xD800u + ((cp - 0x10000u) >> 10));
            unit[1] = (unsigned short)(0xDC00u + ((cp - 0x10000u) & 0x3FFu));
            n = 2u;
        }
        for (i = 0; i < n; ++i, ++at)
        {
            if (fmt == USER32_CF_UNICODETEXT)
                w[at] = unit[i];
            else
                a[at] = user32_32_wide_to_acp_char(unit[i]);
        }
    }
    if (fmt == USER32_CF_UNICODETEXT)
        w[at] = 0;
    else
        a[at] = '\0';
}

/* The block last handed out per format: [0] CF_TEXT, [1] CF_UNICODETEXT. */
static void* s_user32_clip_out[2];
/* This OpenClipboard session already stored CF_UNICODETEXT. */
static int s_user32_clip_has_wide;

static int user32_clip_is_text(unsigned fmt)
{
    return fmt == USER32_CF_TEXT || fmt == USER32_CF_UNICODETEXT;
}

static void user32_clip_new_session(void)
{
    s_user32_clip_has_wide = 0;
}

static int user32_clip_available(unsigned fmt)
{
    return user32_clip_is_text(fmt) && user32_clip_sys_get((char*)0, 0u) > 0;
}

/* NULL when the clipboard is empty, the format is unknown, or the kernel
 * refused because this process is not in the foreground. */
static void* user32_clip_get(unsigned fmt)
{
    const unsigned unit = (fmt == USER32_CF_UNICODETEXT) ? 2u : 1u;
    int len;
    char* utf8;
    void* out;
    void* old;
    if (!user32_clip_is_text(fmt))
        return (void*)0;
    len = user32_clip_sys_get((char*)0, 0u);
    if (len <= 0 || (unsigned)len >= USER32_CLIP_UTF8_MAX)
        return (void*)0;
    utf8 = (char*)user32_clip_heap_alloc((unsigned)len + 1u);
    if (!utf8)
        return (void*)0;
    out = (void*)0;
    /* The text may have changed since the length query; the kernel then cuts
     * it to this buffer on a character boundary. */
    if (user32_clip_sys_get(utf8, (unsigned)len + 1u) > 0)
        out = user32_clip_heap_alloc(((unsigned)len + 1u) * unit);
    if (out)
        user32_clip_decode(fmt, utf8, out);
    user32_clip_heap_free(utf8);
    if (!out)
        return (void*)0;
    old = __atomic_exchange_n(&s_user32_clip_out[unit - 1u], out, __ATOMIC_ACQ_REL);
    if (old)
        user32_clip_heap_free(old);
    return out;
}

/* 1 when stored. Programs offer CF_UNICODETEXT and an ANSI copy of it in
 * either order; the ANSI one must not replace the full text. */
static int user32_clip_set(unsigned fmt, const void* text)
{
    char* utf8;
    int ok = 0;
    if (!user32_clip_is_text(fmt) || !text)
        return 0;
    if (fmt == USER32_CF_TEXT && s_user32_clip_has_wide)
        return 1;
    utf8 = (char*)user32_clip_heap_alloc(USER32_CLIP_UTF8_MAX);
    if (!utf8)
        return 0;
    if (user32_clip_encode(fmt, text, utf8, USER32_CLIP_UTF8_MAX) != USER32_CLIP_TOO_LONG)
        ok = user32_clip_sys_set(utf8) > 0;
    user32_clip_heap_free(utf8);
    if (ok && fmt == USER32_CF_UNICODETEXT)
        s_user32_clip_has_wide = 1;
    return ok;
}

#endif /* DUETOS_USER32_CLIP_IMPL_H */
