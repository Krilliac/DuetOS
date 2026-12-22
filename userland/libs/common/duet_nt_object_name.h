#ifndef DUETOS_USERLAND_NT_OBJECT_NAME_H
#define DUETOS_USERLAND_NT_OBJECT_NAME_H

/*
 * userland/libs/common/duet_nt_object_name.h
 *
 * The name of a mutex, event or semaphore as a native program passes it to
 * NtCreate* / NtOpen*, turned into the name that kernel32 gives the kernel for
 * the same object. Shared by ntdll.dll and the PE32 ntdll, and by host tests.
 */

/* The kernel's limit (kNamedKObjectMaxNameLen), with the terminator. */
#define DUET_NT_OBJECT_NAME_CAP 64u

/* If the path `s` starts with `prefix` (ASCII, any case), its length, else 0. */
static inline unsigned int duet_nt_path_prefix(const unsigned short* s, unsigned int chars, const char* prefix)
{
    unsigned int n = 0;
    for (; prefix[n] != 0; ++n)
    {
        if (n >= chars)
            return 0;
        unsigned int c = s[n];
        unsigned int want = (unsigned char)prefix[n];
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        if (want >= 'A' && want <= 'Z')
            want += 'a' - 'A';
        if (c != want)
            return 0;
    }
    return n;
}

/* `s` has `chars` UTF-16 units and need not be terminated. Returns 0 with the
 * name in `out`, else an NTSTATUS:
 *   0xC000003A STATUS_OBJECT_PATH_NOT_FOUND: a path into a directory that the
 *              kernel's name table does not have
 *   0xC0000033 STATUS_OBJECT_NAME_INVALID: empty, longer than the kernel's
 *              limit, or with a NUL or a unit above 0xFF. Such a name is
 *              refused, not cut or masked: that could be the name of another
 *              object. Units up to 0xFF are bytes, as in kernel32's
 *              Win32WidePathToNarrow, so both reach the same object. */
// GAP: "\BaseNamedObjects\X" is the program's own name X, not "Global\X" as from session 1 on Windows; other directories are refused - revisit with an object directory
static inline unsigned int duet_nt_object_name(const unsigned short* s, unsigned int chars,
                                               char out[DUET_NT_OBJECT_NAME_CAP])
{
    unsigned int at = 0;
    if (chars != 0u && s[0] == '\\')
    {
        at = duet_nt_path_prefix(s, chars, "\\Sessions\\");
        if (at != 0u)
        {
            const unsigned int digits = at;
            while (at < chars && s[at] >= '0' && s[at] <= '9')
                ++at;
            if (at == digits)
                return 0xC000003Au;
        }
        const unsigned int directory = duet_nt_path_prefix(s + at, chars - at, "\\BaseNamedObjects\\");
        if (directory == 0u)
            return 0xC000003Au;
        at += directory;
    }

    const unsigned int length = chars - at;
    if (length == 0u || length >= DUET_NT_OBJECT_NAME_CAP)
        return 0xC0000033u;
    unsigned int leaf = duet_nt_path_prefix(s + at, length, "Global\\");
    if (leaf == 0u)
        leaf = duet_nt_path_prefix(s + at, length, "Local\\");
    for (unsigned int i = 0; i < length; ++i)
    {
        const unsigned short c = s[at + i];
        if (c == 0u || c > 0xFFu)
            return 0xC0000033u;
        if (c == '\\' && i >= leaf)
            return 0xC000003Au;
        out[i] = (char)(unsigned char)c;
    }
    out[length] = 0;
    return 0u;
}

#endif /* DUETOS_USERLAND_NT_OBJECT_NAME_H */
