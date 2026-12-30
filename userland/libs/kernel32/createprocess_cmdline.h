#ifndef DUETOS_KERNEL32_CREATEPROCESS_CMDLINE_H
#define DUETOS_KERNEL32_CREATEPROCESS_CMDLINE_H

/*
 * Bounded executable-token extraction for CreateProcessA (CreateProcessW
 * turns its strings into bytes and calls that).
 *
 * A non-null application name is copied exactly. Otherwise the first
 * whitespace-delimited command-line token is selected, with a quoted first
 * token allowing spaces in the executable path. The current spawn ABI accepts
 * only this path; trailing arguments remain intentionally unpropagated.
 *
 * Fails on an empty, unterminated or overlong path and leaves `out` empty.
 */

static inline int Win32CreateProcessIsSpace(unsigned int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static inline int Win32ExtractCreateProcessExecutableA(const char* application, const char* command_line, char* out,
                                                       unsigned long out_cap)
{
    if (out == (char*)0 || out_cap == 0)
        return 0;
    out[0] = '\0';

    const char* src = application;
    int quoted = 0;
    if (src == (const char*)0)
    {
        src = command_line;
        if (src == (const char*)0)
            return 0;
        while (Win32CreateProcessIsSpace((unsigned char)*src))
            ++src;
        if (*src == '"')
        {
            quoted = 1;
            ++src;
        }
    }

    unsigned long length = 0;
    for (;;)
    {
        const unsigned char c = (unsigned char)*src;
        if (quoted)
        {
            if (c == '"')
            {
                if (length == 0 || (src[1] != '\0' && !Win32CreateProcessIsSpace((unsigned char)src[1])))
                {
                    out[0] = '\0';
                    return 0;
                }
                out[length] = '\0';
                return 1;
            }
            if (c == '\0')
            {
                out[0] = '\0';
                return 0;
            }
        }
        else if (c == '\0' || (application == (const char*)0 && Win32CreateProcessIsSpace(c)))
        {
            if (length == 0)
                return 0;
            out[length] = '\0';
            return 1;
        }

        if (length + 1 >= out_cap)
        {
            out[0] = '\0';
            return 0;
        }
        out[length++] = (char)c;
        ++src;
    }
}

#endif /* DUETOS_KERNEL32_CREATEPROCESS_CMDLINE_H */
