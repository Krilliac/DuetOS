/*
 * userland/libs/shlwapi/shlwapi.c
 *
 * Freestanding DuetOS shlwapi.dll. Path* / Str* string helpers,
 * the bounded wnsprintfA/W printf pair (format engine shared with
 * user32 via user32_wsprintf_core.h) and the StrToIntExA/W parsers
 * (core in shlwapi_parse.h, pinned by the hosted test
 * tests/host/test_kernel32_nls.cpp) — almost all pure-C loops.
 * PathFileExistsA/W is the one exception: it issues
 * SYS_FILE_QUERY_ATTRIBUTES (= 151) so a real existence check works
 * against the kernel's mounted filesystems instead of unconditionally
 * returning FALSE.
 */

typedef int BOOL;
typedef unsigned int DWORD;
typedef unsigned short wchar_t16;
typedef unsigned long long size_t;

#include "../user32/user32_wsprintf_core.h"
#include "shlwapi_parse.h"
#include "../common/duet_path.h"

#define NO_BUILTIN_LOOPS __attribute__((no_builtin("strlen", "strcmp", "strstr")))

static size_t wlen(const wchar_t16* s)
{
    size_t n = 0;
    while (s && s[n])
        ++n;
    return n;
}

static size_t alen(const char* s)
{
    size_t n = 0;
    while (s && s[n])
        ++n;
    return n;
}

/* Path* narrow */

/* Translate a Win32 path prefix to the kernel's "/disk/N" form.
 * Inline mirror of kernel32::Win32PathPrefixA so shlwapi keeps
 * its build-time independence from kernel32. Returns the number
 * of bytes consumed from `in`. */
static unsigned long path_xlat_prefix(const char* in, char* out, unsigned long out_cap, unsigned long* out_written)
{
    *out_written = 0;
    if (out_cap == 0)
        return 0;
    out[0] = 0;
    unsigned long ci = 0;
    /* Strip "\\?\" extended-length prefix(es). */
    for (;;)
    {
        if ((in[ci] == '\\' || in[ci] == '/') && (in[ci + 1] == '\\' || in[ci + 1] == '/') && in[ci + 2] == '?' &&
            (in[ci + 3] == '\\' || in[ci + 3] == '/'))
            ci += 4;
        else
            break;
    }
    char letter = in[ci];
    if (((letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z')) && in[ci + 1] == ':')
    {
        char upper = (letter >= 'a' && letter <= 'z') ? (char)(letter - 'a' + 'A') : letter;
        int idx = (upper < 'C') ? 0 : (upper - 'C');
        const char* prefix = "/disk/";
        unsigned long pi = 0;
        while (prefix[pi] && pi + 1 < out_cap)
        {
            out[pi] = prefix[pi];
            ++pi;
        }
        if (pi + 1 < out_cap)
        {
            if (idx >= 10)
                out[pi++] = (char)('0' + (idx / 10));
            if (pi + 1 < out_cap)
                out[pi++] = (char)('0' + (idx % 10));
        }
        out[pi] = 0;
        *out_written = pi;
        ci += 2;
    }
    return ci;
}

static void path_xlat_full(const char* in, char* out, unsigned long out_cap)
{
    if (out_cap == 0)
        return;
    unsigned long prefix_len = 0;
    unsigned long consumed = path_xlat_prefix(in, out, out_cap, &prefix_len);
    in += consumed;
    unsigned long ci = prefix_len;
    while (in[0] != 0 && ci + 1 < out_cap)
    {
        char c = (in[0] == '\\') ? '/' : in[0];
        out[ci] = c;
        ++ci;
        ++in;
    }
    out[ci] = 0;
}

#ifndef DUETOS_SHLWAPI_HOST_TEST
static long long shlwapi_sys_query_attributes(const char* kpath, int len, unsigned char* info56)
{
    long long status;
    register long long r10 __asm__("r10") = 56;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)151) /* SYS_FILE_QUERY_ATTRIBUTES */, "D"((long long)kpath), "S"((long long)len),
                       "d"((long long)info56), "r"(r10)
                     : "memory");
    return status;
}

static long long shlwapi_sys_registry(long long op, long long a1, long long a2, long long a3, long long a4)
{
    long long status;
    register long long r10 __asm__("r10") = a3;
    register long long r8 __asm__("r8") = a4;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)130) /* SYS_REGISTRY */, "D"(op), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
                     : "memory");
    return status;
}
#endif /* !DUETOS_SHLWAPI_HOST_TEST */

/* FILE_ATTRIBUTE_* bits of an existing path, 0 when it names nothing. */
static DWORD path_attributes(const char* p)
{
    if (!p)
        return 0;
    char kpath[256];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    path_xlat_full(p, kpath, sizeof(kpath));
    int len = 0;
    while (kpath[len] != 0 && len < 255)
        ++len;
    if (len == 0)
        return 0;
    /* FILE_NETWORK_OPEN_INFORMATION (56 bytes): FileAttributes at +48. */
    unsigned char info[56];
    for (unsigned long i = 0; i < sizeof(info); ++i)
        info[i] = 0;
    if (shlwapi_sys_query_attributes(kpath, len, info) != 0)
        return 0;
    return (DWORD)info[48] | ((DWORD)info[49] << 8);
}

/* Narrow a wide path or name for the kernel. A unit it cannot carry, or a string
 * that does not fit, is refused (0): masking would name something else. */
static int narrow_strict(const wchar_t16* src, char* dst, unsigned cap)
{
    unsigned i = 0;
    for (; src[i]; ++i)
    {
        if (src[i] >= 0x7Fu || i + 1u >= cap)
            return 0;
        dst[i] = (char)src[i];
    }
    dst[i] = 0;
    return 1;
}

__declspec(dllexport) BOOL PathFileExistsA(const char* p)
{
    return path_attributes(p) != 0u;
}

__declspec(dllexport) char* PathFindExtensionA(const char* p)
{
    if (!p)
        return (char*)0;
    size_t n = alen(p);
    const char* dot = (const char*)0;
    for (size_t i = 0; i < n; ++i)
    {
        if (p[i] == '.')
            dot = p + i;
        else if (p[i] == '\\' || p[i] == '/' || p[i] == ' ')
            dot = (const char*)0;
    }
    return (char*)(dot ? dot : p + n);
}

__declspec(dllexport) char* PathFindFileNameA(const char* p)
{
    if (!p)
        return (char*)0;
    size_t n = alen(p);
    size_t last_sep = 0;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == '\\' || p[i] == '/')
            last_sep = i + 1;
    return (char*)(p + last_sep);
}

/* Path* wide */

__declspec(dllexport) BOOL PathFileExistsW(const wchar_t16* p)
{
    char ascii[256];
    if (!p || !narrow_strict(p, ascii, sizeof(ascii)))
        return 0;
    return PathFileExistsA(ascii);
}

__declspec(dllexport) wchar_t16* PathFindExtensionW(const wchar_t16* p)
{
    if (!p)
        return (wchar_t16*)0;
    size_t n = wlen(p);
    const wchar_t16* dot = (const wchar_t16*)0;
    for (size_t i = 0; i < n; ++i)
    {
        if (p[i] == '.')
            dot = p + i;
        else if (p[i] == '\\' || p[i] == '/' || p[i] == ' ')
            dot = (const wchar_t16*)0;
    }
    return (wchar_t16*)(dot ? dot : p + n);
}

__declspec(dllexport) wchar_t16* PathFindFileNameW(const wchar_t16* p)
{
    if (!p)
        return (wchar_t16*)0;
    size_t n = wlen(p);
    size_t last_sep = 0;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == '\\' || p[i] == '/')
            last_sep = i + 1;
    return (wchar_t16*)(p + last_sep);
}

__declspec(dllexport) BOOL PathIsDirectoryW(const wchar_t16* p)
{
    char ascii[256];
    if (!p || !narrow_strict(p, ascii, sizeof(ascii)))
        return 0;
    return (path_attributes(ascii) & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0u;
}

__declspec(dllexport) BOOL PathRemoveFileSpecW(wchar_t16* p)
{
    if (!p)
        return 0;
    /* The root ("C:\", "C:", "\\", "\") stays. */
    size_t root = 0;
    if (duet_path_has_drive(p))
        root = p[2] == '\\' ? 3 : 2;
    else if (duet_path_is_unc(p))
        root = 2;
    else if (p[0] == '\\' || p[0] == '/')
        root = 1;
    const size_t n = wlen(p);
    if (n <= root)
        return 0;
    size_t cut = root;
    for (size_t i = root; i < n; ++i)
        if (p[i] == '\\' || p[i] == '/')
            cut = i;
    p[cut] = 0;
    return 1;
}

__declspec(dllexport) void PathStripPathW(wchar_t16* p)
{
    if (!p)
        return;
    size_t n = wlen(p);
    size_t last_sep = 0;
    int found = 0;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == '\\' || p[i] == '/')
        {
            last_sep = i + 1;
            found = 1;
        }
    if (!found)
        return;
    size_t j = 0;
    for (size_t i = last_sep; i <= n; ++i)
        p[j++] = p[i];
}

__declspec(dllexport) wchar_t16* PathAddBackslashW(wchar_t16* p)
{
    if (!p)
        return (wchar_t16*)0;
    size_t n = duet_path_len(p, DUET_MAX_PATH);
    if (n >= DUET_MAX_PATH)
        return (wchar_t16*)0;
    if (n > 0 && p[n - 1] != '\\' && p[n - 1] != '/')
    {
        if (n + 2 > DUET_MAX_PATH)
            return (wchar_t16*)0;
        p[n++] = '\\';
        p[n] = 0;
    }
    return p + n;
}

__declspec(dllexport) BOOL PathAppendW(wchar_t16* dst, const wchar_t16* more)
{
    if (!dst || !more)
        return 0;
    return duet_path_append(dst, more);
}

__declspec(dllexport) wchar_t16* PathCombineW(wchar_t16* dst, const wchar_t16* base, const wchar_t16* tail)
{
    if (!dst)
        return (wchar_t16*)0;
    if (!base && !tail)
    {
        dst[0] = 0;
        return (wchar_t16*)0;
    }
    return duet_path_combine(dst, base, tail) ? dst : (wchar_t16*)0;
}

/* Str* */

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpW(const wchar_t16* a, const wchar_t16* b)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpNW(const wchar_t16* a, const wchar_t16* b, int n)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    for (int i = 0; i < n; ++i)
    {
        if (!a[i] || a[i] != b[i])
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS wchar_t16* StrStrW(const wchar_t16* haystack, const wchar_t16* needle)
{
    if (!haystack || !needle)
        return (wchar_t16*)0;
    if (!needle[0])
        return (wchar_t16*)haystack;
    for (size_t i = 0; haystack[i]; ++i)
    {
        size_t j = 0;
        while (needle[j] && haystack[i + j] == needle[j])
            ++j;
        if (!needle[j])
            return (wchar_t16*)(haystack + i);
    }
    return (wchar_t16*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS wchar_t16* StrStrIW(const wchar_t16* haystack, const wchar_t16* needle)
{
    if (!haystack || !needle)
        return (wchar_t16*)0;
    if (!needle[0])
        return (wchar_t16*)haystack;
    for (size_t i = 0; haystack[i]; ++i)
    {
        size_t j = 0;
        while (needle[j])
        {
            wchar_t16 h = haystack[i + j];
            wchar_t16 n = needle[j];
            if (h >= 'A' && h <= 'Z')
                h = (wchar_t16)(h + ('a' - 'A'));
            if (n >= 'A' && n <= 'Z')
                n = (wchar_t16)(n + ('a' - 'A'));
            if (h != n)
                break;
            ++j;
        }
        if (!needle[j])
            return (wchar_t16*)(haystack + i);
    }
    return (wchar_t16*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpIW(const wchar_t16* a, const wchar_t16* b)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *b)
    {
        wchar_t16 ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (wchar_t16)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (wchar_t16)(cb + ('a' - 'A'));
        if (ca != cb)
            return (int)ca - (int)cb;
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpNIW(const wchar_t16* a, const wchar_t16* b, int n)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    for (int i = 0; i < n; ++i)
    {
        wchar_t16 ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (wchar_t16)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (wchar_t16)(cb + ('a' - 'A'));
        if (!ca || ca != cb)
            return (int)ca - (int)cb;
    }
    return 0;
}

/* ---- ANSI string helpers ---- */

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpA(const char* a, const char* b)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpNA(const char* a, const char* b, int n)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    for (int i = 0; i < n; ++i)
    {
        if (!a[i] || a[i] != b[i])
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpIA(const char* a, const char* b)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *b)
    {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) NO_BUILTIN_LOOPS int StrCmpNIA(const char* a, const char* b, int n)
{
    if (!a || !b)
        return (a == b) ? 0 : (a ? 1 : -1);
    for (int i = 0; i < n; ++i)
    {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (!ca || ca != cb)
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS char* StrStrA(const char* haystack, const char* needle)
{
    if (!haystack || !needle)
        return (char*)0;
    if (!needle[0])
        return (char*)haystack;
    for (size_t i = 0; haystack[i]; ++i)
    {
        size_t j = 0;
        while (needle[j] && haystack[i + j] == needle[j])
            ++j;
        if (!needle[j])
            return (char*)(haystack + i);
    }
    return (char*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS char* StrStrIA(const char* haystack, const char* needle)
{
    if (!haystack || !needle)
        return (char*)0;
    if (!needle[0])
        return (char*)haystack;
    for (size_t i = 0; haystack[i]; ++i)
    {
        size_t j = 0;
        while (needle[j])
        {
            char h = haystack[i + j];
            char n = needle[j];
            if (h >= 'A' && h <= 'Z')
                h = (char)(h + ('a' - 'A'));
            if (n >= 'A' && n <= 'Z')
                n = (char)(n + ('a' - 'A'));
            if (h != n)
                break;
            ++j;
        }
        if (!needle[j])
            return (char*)(haystack + i);
    }
    return (char*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS char* StrChrA(const char* s, int c)
{
    if (!s)
        return (char*)0;
    while (*s)
    {
        if (*s == (char)c)
            return (char*)s;
        ++s;
    }
    return (c == 0) ? (char*)s : (char*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS wchar_t16* StrChrW(const wchar_t16* s, wchar_t16 c)
{
    if (!s)
        return (wchar_t16*)0;
    while (*s)
    {
        if (*s == c)
            return (wchar_t16*)s;
        ++s;
    }
    return (c == 0) ? (wchar_t16*)s : (wchar_t16*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS char* StrRChrA(const char* s, const char* end, int c)
{
    if (!s)
        return (char*)0;
    if (!end)
        end = s + alen(s);
    const char* p = end;
    while (p > s)
    {
        --p;
        if (*p == (char)c)
            return (char*)p;
    }
    return (char*)0;
}

__declspec(dllexport) NO_BUILTIN_LOOPS wchar_t16* StrRChrW(const wchar_t16* s, const wchar_t16* end, wchar_t16 c)
{
    if (!s)
        return (wchar_t16*)0;
    if (!end)
        end = s + wlen(s);
    const wchar_t16* p = end;
    while (p > s)
    {
        --p;
        if (*p == c)
            return (wchar_t16*)p;
    }
    return (wchar_t16*)0;
}

/* ---- Path predicates / mutators (pure logic) ---- */

/* Relative iff first character isn't '\\' or '/' AND not "X:" drive. */
__declspec(dllexport) BOOL PathIsRelativeA(const char* p)
{
    if (!p || !p[0])
        return 1;
    if (p[0] == '\\' || p[0] == '/')
        return 0;
    if (p[1] == ':')
        return 0;
    return 1;
}

__declspec(dllexport) BOOL PathIsRelativeW(const wchar_t16* p)
{
    if (!p || !p[0])
        return 1;
    if (p[0] == '\\' || p[0] == '/')
        return 0;
    if (p[1] == ':')
        return 0;
    return 1;
}

__declspec(dllexport) void PathRemoveExtensionA(char* p)
{
    if (!p)
        return;
    size_t n = alen(p);
    for (size_t i = n; i > 0; --i)
    {
        char c = p[i - 1];
        if (c == '\\' || c == '/')
            return;
        if (c == '.')
        {
            p[i - 1] = 0;
            return;
        }
    }
}

__declspec(dllexport) void PathRemoveExtensionW(wchar_t16* p)
{
    if (!p)
        return;
    size_t n = wlen(p);
    for (size_t i = n; i > 0; --i)
    {
        wchar_t16 c = p[i - 1];
        if (c == '\\' || c == '/')
            return;
        if (c == '.')
        {
            p[i - 1] = 0;
            return;
        }
    }
}

__declspec(dllexport) BOOL PathRemoveBackslashA(char* p)
{
    if (!p)
        return 0;
    size_t n = alen(p);
    if (n > 0 && (p[n - 1] == '\\' || p[n - 1] == '/'))
    {
        p[n - 1] = 0;
        return 1;
    }
    return 0;
}

__declspec(dllexport) BOOL PathRemoveBackslashW(wchar_t16* p)
{
    if (!p)
        return 0;
    size_t n = wlen(p);
    if (n > 0 && (p[n - 1] == '\\' || p[n - 1] == '/'))
    {
        p[n - 1] = 0;
        return 1;
    }
    return 0;
}

__declspec(dllexport) char* PathAddBackslashA(char* p)
{
    if (!p)
        return (char*)0;
    size_t n = 0;
    while (n < DUET_MAX_PATH && p[n])
        ++n;
    if (n >= DUET_MAX_PATH)
        return (char*)0;
    if (n > 0 && p[n - 1] != '\\' && p[n - 1] != '/')
    {
        if (n + 2 > DUET_MAX_PATH)
            return (char*)0;
        p[n++] = '\\';
        p[n] = 0;
    }
    return p + n;
}

/* PathMatchSpec: case-insensitive glob matching of '*' and '?'. */
static int match_spec_w(const wchar_t16* s, const wchar_t16* pat)
{
    while (*pat)
    {
        if (*pat == '*')
        {
            ++pat;
            if (!*pat)
                return 1;
            while (*s)
            {
                if (match_spec_w(s, pat))
                    return 1;
                ++s;
            }
            return 0;
        }
        if (!*s)
            return 0;
        if (*pat != '?')
        {
            wchar_t16 a = *s, b = *pat;
            if (a >= 'A' && a <= 'Z')
                a = (wchar_t16)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z')
                b = (wchar_t16)(b + ('a' - 'A'));
            if (a != b)
                return 0;
        }
        ++s;
        ++pat;
    }
    return *s == 0;
}

__declspec(dllexport) BOOL PathMatchSpecW(const wchar_t16* s, const wchar_t16* pat)
{
    if (!s || !pat)
        return 0;
    return match_spec_w(s, pat);
}

/* PathCanonicalizeW — collapse "." and "..". */
__declspec(dllexport) BOOL PathCanonicalizeW(wchar_t16* dst, const wchar_t16* src)
{
    if (dst == (wchar_t16*)0 || src == (const wchar_t16*)0)
        return 0;
    /* Through combine: it bounds the input and allows dst == src. */
    return duet_path_combine(dst, src, (const wchar_t16*)0);
}

/* PathRenameExtensionW. */
__declspec(dllexport) BOOL PathRenameExtensionW(wchar_t16* path, const wchar_t16* new_ext)
{
    if (path == (wchar_t16*)0 || new_ext == (const wchar_t16*)0)
        return 0;
    int n = 0;
    while (path[n] != 0)
        ++n;
    int dot = -1;
    for (int i = n - 1; i >= 0; --i)
    {
        if (path[i] == '.')
        {
            dot = i;
            break;
        }
        if (path[i] == '\\' || path[i] == '/')
            break;
    }
    int trim = (dot >= 0) ? dot : n;
    const int ext_len = (int)duet_path_len(new_ext, DUET_MAX_PATH);
    if (trim + ext_len >= DUET_MAX_PATH)
        return 0;
    int j = 0;
    while (new_ext[j] != 0)
    {
        path[trim + j] = new_ext[j];
        ++j;
    }
    path[trim + j] = 0;
    return 1;
}

/* PathQuoteSpacesW — wrap path in "" if it contains a space. */
__declspec(dllexport) void PathQuoteSpacesW(wchar_t16* p)
{
    if (p == (wchar_t16*)0)
        return;
    int has_space = 0;
    int n = 0;
    while (p[n] != 0)
    {
        if (p[n] == ' ')
            has_space = 1;
        ++n;
    }
    if (!has_space)
        return;
    /* Shift right by 1 to make room for opening quote, then append closing quote. */
    for (int i = n; i >= 0; --i)
        p[i + 1] = p[i];
    p[0] = '"';
    p[n + 1] = '"';
    p[n + 2] = 0;
}

/* PathUnquoteSpacesW — strip outer "" if present. */
__declspec(dllexport) void PathUnquoteSpacesW(wchar_t16* p)
{
    if (p == (wchar_t16*)0 || p[0] != '"')
        return;
    int n = 0;
    while (p[n] != 0)
        ++n;
    if (n < 2 || p[n - 1] != '"')
        return;
    for (int i = 0; i < n - 2; ++i)
        p[i] = p[i + 1];
    p[n - 2] = 0;
}

/* ---- Bounded printf + string-to-int ---- */

/* wnsprintfA / wnsprintfW — shlwapi's bounded wsprintf. Shares the
 * user32 restricted-printf engine (user32_wsprintf_core.h); writes at
 * most cchDest-1 chars + NUL and returns the count written (excluding
 * the NUL), or a negative value if the output was truncated, per the
 * Win32 contract. */
__declspec(dllexport) int wnsprintfA(char* dst, int cchDest, const char* fmt, ...)
{
    duetos_valist ap;
    __builtin_va_start(ap, fmt);
    int r = duetos_wvsnprintf_a(dst, cchDest, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

__declspec(dllexport) int wnsprintfW(wchar_t16* dst, int cchDest, const wchar_t16* fmt, ...)
{
    duetos_valist ap;
    __builtin_va_start(ap, fmt);
    int r = duetos_wvsnprintf_w(dst, cchDest, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

/* StrToIntExA / StrToIntExW — decimal (and, with STIF_SUPPORT_HEX,
 * "0x"-prefixed hex) string-to-int. Core in shlwapi_parse.h. */
__declspec(dllexport) BOOL StrToIntExA(const char* s, DWORD flags, int* out)
{
    return str_to_int_ex_core_a(s, flags, out);
}

__declspec(dllexport) BOOL StrToIntExW(const wchar_t16* s, DWORD flags, int* out)
{
    return str_to_int_ex_core_w(s, flags, out);
}

/* Registry statuses SHDeleteKeyW can meet, as Win32 errors. */
static long sh_reg_error(long long status)
{
    const unsigned int st = (unsigned int)status;
    if (st == 0u)
        return 0L;
    if (st == 0xC0000022u || st == 0xC0000121u)
        return 5L; /* ERROR_ACCESS_DENIED: not permitted, or a built-in descendant */
    if (st == 0xC0000008u)
        return 6L; /* ERROR_INVALID_HANDLE */
    if (st == 0xC000000Du)
        return 87L; /* ERROR_INVALID_PARAMETER */
    if (st == 0xC000017Cu)
        return 1018L; /* ERROR_KEY_DELETED */
    if (st == 0xC000014Du)
        return 1016L; /* ERROR_REGISTRY_IO_FAILED */
    return 2L; /* ERROR_FILE_NOT_FOUND */
}

/* Delete `name` under `parent` with everything below it, children first. The
 * kernel's 128-byte key path bounds the recursion. */
static long sh_delete_tree(unsigned long long parent, const char* name)
{
    long long key = 0;
    long rc = sh_reg_error(shlwapi_sys_registry(1 /* open */, (long long)parent, (long long)name, (long long)&key, 0));
    if (rc != 0L)
        return rc;
    for (;;)
    {
        /* u64-aligned: the kernel writes a 32-byte header, then the name. */
        unsigned long long stage[24];
        const long long st =
            shlwapi_sys_registry(9 /* enum key */, key, 0, (long long)stage, (long long)sizeof(stage));
        if ((unsigned int)st == 0x8000001Au /* no more entries */)
            break;
        rc = sh_reg_error(st);
        if (rc != 0L)
            break;
        const unsigned char* raw = (const unsigned char*)stage;
        char child[161];
        unsigned int len = *(const unsigned int*)(raw + 16);
        if (len >= sizeof(child))
            len = sizeof(child) - 1u;
        for (unsigned int i = 0; i < len; ++i)
            child[i] = (char)raw[32u + i];
        child[len] = 0;
        rc = sh_delete_tree((unsigned long long)key, child);
        if (rc != 0L)
            break;
    }
    (void)shlwapi_sys_registry(2 /* close */, key, 0, 0, 0);
    if (rc != 0L)
        return rc;
    return sh_reg_error(shlwapi_sys_registry(11 /* delete key */, (long long)parent, (long long)name, 0, 0));
}

__declspec(dllexport) long SHDeleteKeyW(void* hkey, const wchar_t16* pszSubKey)
{
    // GAP: a NULL or empty subkey (empty hkey itself) is refused - revisit when a caller needs it.
    if (!hkey || !pszSubKey || !pszSubKey[0])
        return 87L;
    char path[256];
    if (!narrow_strict(pszSubKey, path, sizeof(path)))
        return 2L;
    unsigned long long root = (unsigned long long)hkey;
    if ((root >> 32) == 0xFFFFFFFFull)
        root &= 0xFFFFFFFFull; /* sign-extended predefined HKEY */
    return sh_delete_tree(root, path);
}

__declspec(dllexport) int StrCmpLogicalW(const wchar_t16* psz1, const wchar_t16* psz2)
{
    if (!psz1 || !psz2)
        return psz1 == psz2 ? 0 : (psz1 ? 1 : -1);
    while (*psz1 && *psz2)
    {
        if (*psz1 >= '0' && *psz1 <= '9' && *psz2 >= '0' && *psz2 <= '9')
        {
            unsigned long long n1 = 0;
            unsigned long long n2 = 0;
            while (*psz1 >= '0' && *psz1 <= '9')
                n1 = n1 * 10ULL + (unsigned long long)(*psz1++ - '0');
            while (*psz2 >= '0' && *psz2 <= '9')
                n2 = n2 * 10ULL + (unsigned long long)(*psz2++ - '0');
            if (n1 != n2)
                return n1 < n2 ? -1 : 1;
            continue;
        }
        wchar_t16 c1 = *psz1++;
        wchar_t16 c2 = *psz2++;
        if (c1 >= 'A' && c1 <= 'Z')
            c1 = (wchar_t16)(c1 - 'A' + 'a');
        if (c2 >= 'A' && c2 <= 'Z')
            c2 = (wchar_t16)(c2 - 'A' + 'a');
        if (c1 != c2)
            return c1 < c2 ? -1 : 1;
    }
    return (*psz1 == *psz2) ? 0 : (*psz1 ? 1 : -1);
}

__declspec(dllexport) long AssocQueryStringW(DWORD flags, DWORD str, const wchar_t16* pszAssoc,
                                             const wchar_t16* pszExtra, wchar_t16* pszOut, DWORD* pcchOut)
{
    (void)flags;
    (void)str;
    (void)pszAssoc;
    (void)pszExtra;
    if (pszOut && pcchOut && *pcchOut > 0)
        pszOut[0] = 0;
    if (pcchOut)
        *pcchOut = 0;
    return (long)0x80070483UL; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
}

__declspec(dllexport) long SHAutoComplete(void* hwndEdit, DWORD dwFlags)
{
    (void)hwndEdit;
    (void)dwFlags;
    return 0L; /* S_OK */
}
