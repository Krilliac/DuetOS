/*
 * userland/libs/kernel32/kernel32_wpath.h
 *
 * UTF-16 (wide) path -> kernel byte path narrowing shared by the *W file
 * entry points. The kernel path layer takes byte strings; a code unit that
 * does not fit a byte must fail the call, never be masked: `(char)(c & 0xFF)`
 * turns U+0100 into NUL (so "C:\dir\<U+0100>x" silently becomes "C:\dir\") and
 * U+0141 into 'A', which makes DeleteFileW / MoveFileW act on a different path
 * than the caller named.
 *
 * Pure function: no state, no syscalls, safe from any thread. Freestanding
 * (no includes), so a host test can include it directly.
 */

#ifndef DUETOS_KERNEL32_WPATH_H
#define DUETOS_KERNEL32_WPATH_H

#define WIN32_WPATH_TOO_LONG (-1)
#define WIN32_WPATH_UNREPRESENTABLE (-2)

/* Narrows NUL-terminated `w` into `out` (capacity `cap`, including the NUL).
 * Code units 0x01..0xFF map to the same byte value (ASCII and Latin-1, the
 * byte range the kernel path layer carries). Returns the narrowed length, or
 * WIN32_WPATH_TOO_LONG when the string does not fit, or
 * WIN32_WPATH_UNREPRESENTABLE when a code unit is above 0xFF (this includes
 * every surrogate). `out` holds a NUL-terminated (possibly partial) string on
 * every return; callers must not use it after a negative return. */
// GAP: names with code units above U+00FF cannot be opened through the wide APIs - revisit when the kernel path layer carries UTF-8/UTF-16
static inline int Win32WidePathToNarrow(const unsigned short* w, char* out, int cap)
{
    int i = 0;
    if (cap <= 0)
        return WIN32_WPATH_TOO_LONG;
    for (; w[i] != 0; ++i)
    {
        if (i + 1 >= cap)
        {
            out[i] = '\0';
            return WIN32_WPATH_TOO_LONG;
        }
        if (w[i] > 0xFFu)
        {
            out[i] = '\0';
            return WIN32_WPATH_UNREPRESENTABLE;
        }
        out[i] = (char)(unsigned char)w[i];
    }
    out[i] = '\0';
    return i;
}

#endif /* DUETOS_KERNEL32_WPATH_H */
