/*
 * userland/libs/common/duet_dos_glob.h
 *
 * The FindFirstFile name matcher shared by both kernel32 DLLs. Freestanding.
 *
 * Iterative O(N*M) two-pointer backtracking (zero recursion, O(1) stack):
 *   - '*' matches 0 or more characters
 *   - '?' matches any single character
 *   - empty pattern "" matches any non-null name (unfiltered walk)
 *   - "*.*" matches any non-empty name (including dotless names)
 *   - trailing ".*" matches names with or without an extension (e.g. "foo.*"
 *     matches both "foo" and "foo.txt")
 *   - trailing "*." matches names with no dot in the matched suffix
 */
#ifndef DUETOS_COMMON_DOS_GLOB_H
#define DUETOS_COMMON_DOS_GLOB_H

static inline int duet_dos_glob_lower_a(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (int)(unsigned char)(c + ('a' - 'A'));
    return (int)(unsigned char)c;
}

static inline int duet_win32_dos_glob_match(const char* pattern, const char* name)
{
    if (pattern == (const char*)0 || pattern[0] == '\0')
        return (name != (const char*)0) ? 1 : 0;
    if (name == (const char*)0)
        return 0;
    /* Win32 FindFirstFile DOS-glob semantics: "*.*" matches any non-empty
     * entry (including dotless directory names like "encodings"). */
    if (pattern[0] == '*' && pattern[1] == '.' && pattern[2] == '*' && pattern[3] == '\0')
        return name[0] != '\0' ? 1 : 0;

    const char* p = pattern;
    const char* n = name;
    const char* star_p = (const char*)0;
    const char* star_n = (const char*)0;

    while (*n != '\0')
    {
        if (*p == '*')
        {
            while (*p == '*')
                ++p;
            /* Trailing "*." matches iff remaining name contains no '.'. */
            if (p[0] == '.' && p[1] == '\0')
            {
                const char* scan = n;
                while (*scan != '\0' && *scan != '.')
                    ++scan;
                if (*scan == '\0')
                    return 1;
                if (star_p != (const char*)0)
                {
                    p = star_p;
                    ++star_n;
                    n = star_n;
                    continue;
                }
                return 0;
            }
            star_p = p;
            star_n = n;
            continue;
        }
        if (*p == '?' || (*p != '\0' && duet_dos_glob_lower_a(*p) == duet_dos_glob_lower_a(*n)))
        {
            ++p;
            ++n;
            continue;
        }
        if (star_p != (const char*)0)
        {
            p = star_p;
            ++star_n;
            n = star_n;
            continue;
        }
        return 0;
    }

    while (*p == '*')
        ++p;
    /* Win32 trailing ".*" or "." also matches end-of-name with no extension
     * (e.g. "foo.*" matches "foo", "foo." matches "foo"). */
    if (p[0] == '.' && p[1] == '*' && p[2] == '\0')
        return 1;
    if (p[0] == '.' && p[1] == '\0')
        return 1;
    return (*p == '\0') ? 1 : 0;
}

#endif /* DUETOS_COMMON_DOS_GLOB_H */
