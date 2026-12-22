/*
 * userland/libs/common/duet_cmdline.h
 *
 * The CommandLineToArgvW split shared by shell32.dll (x64 and i386), with the
 * rules Windows' shell32 applies:
 *   - The first argument is a program name. Quotes delimit it and backslashes
 *     are literal; unquoted it ends at the first space or control character
 *     (so leading whitespace makes it empty).
 *   - Later arguments split at space / tab outside quotes. 2n backslashes before
 *     a quote give n backslashes and the quote toggles quote mode; 2n+1 give n
 *     backslashes and a literal quote. Three quotes in a row give one.
 * Freestanding, no state, no allocation.
 */
#pragma once

typedef unsigned short duet_cmd_wc;

typedef struct
{
    unsigned long long argc;
    unsigned long long units; /* UTF-16 units including every terminator */
} duet_cmd_size;

/* One pass. With argv and buf NULL it only measures; the second call with arrays
 * of the measured sizes (argv needs argc + 1 slots) fills them. `module` is the
 * sole argument of an empty command line. */
static inline duet_cmd_size duet_cmdline_split(const duet_cmd_wc* s, const duet_cmd_wc* module, duet_cmd_wc** argv,
                                               duet_cmd_wc* buf)
{
    duet_cmd_size r = {0, 0};
    unsigned long long w = 0;
    unsigned long long high = 0; /* backslash pairs are written, then taken back */
#define DUET_CMD_PUT(c)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        if (buf)                                                                                                       \
            buf[w] = (duet_cmd_wc)(c);                                                                                 \
        if (++w > high)                                                                                                \
            high = w;                                                                                                  \
    } while (0)
#define DUET_CMD_BEGIN()                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (argv)                                                                                                      \
            argv[r.argc] = buf + w;                                                                                    \
        ++r.argc;                                                                                                      \
    } while (0)

    DUET_CMD_BEGIN();
    if (!s[0])
    {
        for (; *module; ++module)
            DUET_CMD_PUT(*module);
    }
    else if (*s == '"')
    {
        for (++s; *s && *s != '"'; ++s)
            DUET_CMD_PUT(*s);
        if (*s)
            ++s;
    }
    else
    {
        for (; *s > ' '; ++s)
            DUET_CMD_PUT(*s);
        if (*s)
            ++s;
    }
    DUET_CMD_PUT(0);

    while (*s == ' ' || *s == '\t')
        ++s;
    if (*s)
    {
        unsigned int quotes = 0;
        unsigned long long slashes = 0;
        DUET_CMD_BEGIN();
        while (*s)
        {
            if ((*s == ' ' || *s == '\t') && quotes == 0u)
            {
                DUET_CMD_PUT(0);
                slashes = 0;
                while (*s == ' ' || *s == '\t')
                    ++s;
                if (!*s)
                    goto done;
                DUET_CMD_BEGIN();
            }
            else if (*s == '\\')
            {
                DUET_CMD_PUT('\\');
                ++slashes;
                ++s;
            }
            else if (*s == '"')
            {
                if ((slashes & 1u) == 0u)
                {
                    w -= slashes / 2u;
                    ++quotes;
                }
                else
                {
                    w -= slashes / 2u + 1u;
                    DUET_CMD_PUT('"');
                }
                ++s;
                slashes = 0;
                while (*s == '"')
                {
                    if (++quotes == 3u)
                    {
                        DUET_CMD_PUT('"');
                        quotes = 0;
                    }
                    ++s;
                }
                if (quotes == 2u)
                    quotes = 0;
            }
            else
            {
                DUET_CMD_PUT(*s);
                slashes = 0;
                ++s;
            }
        }
        DUET_CMD_PUT(0);
    }
done:
    if (argv)
        argv[r.argc] = (duet_cmd_wc*)0;
    r.units = high;
    return r;
#undef DUET_CMD_PUT
#undef DUET_CMD_BEGIN
}
