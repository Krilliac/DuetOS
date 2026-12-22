/*
 * userland/libs/msvcrt/msvcrt.c
 *
 * Freestanding DuetOS msvcrt.dll — string intrinsics
 * (strlen, strcmp, strcpy, strchr, wcslen, wcscmp, wcscpy,
 * wcschr). Retires the + 29/31 flat stubs in
 * kernel/subsystems/win32/thunks.cpp.
 *
 * All implementations are plain C loops. `-fno-builtin` +
 * `__attribute__((no_builtin(...)))` prevent clang from
 * recognising the loops as str or wcs intrinsics and turning
 * them into tail calls to themselves.
 *
 * Build: tools/build/build-msvcrt-dll.sh
 *   clang --target=x86_64-pc-windows-msvc + lld-link /dll
 *   /noentry /nodefaultlib /base:0x10040000.
 */

typedef unsigned long long size_t;
typedef unsigned short wchar_t16; /* Win32 wchar_t is UTF-16, 16 bits */

#include "../kernel32/kernel32_wpath.h"
#include "msvcrt_exc.h"

/* Clang recognises a subset of the str* builtins but not every
 * wcs* name (wcscpy / wcschr aren't in its builtin list). Only
 * list the names clang actually knows; -fno-builtin on the
 * command line handles the rest. */
#define NO_BUILTIN_STR __attribute__((no_builtin("strlen", "strcmp", "strcpy", "strchr")))
#define NO_BUILTIN_WCS __attribute__((no_builtin("wcslen", "wcscmp")))

/* ------------------------------------------------------------------
 * Narrow string intrinsics (ASCII / UTF-8 bytes)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NO_BUILTIN_STR size_t strlen(const char* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

__declspec(dllexport) NO_BUILTIN_STR int strcmp(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    /* Compare as unsigned to match real Windows msvcrt's
     * contract (byte-lexicographic). */
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) NO_BUILTIN_STR char* strcpy(char* dst, const char* src)
{
    char* d = dst;
    while ((*d++ = *src++) != 0)
    { /* copy including NUL */
    }
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strcat(char* dst, const char* src)
{
    char* d = dst;
    while (*d != 0)
        ++d;
    while ((*d++ = *src++) != 0)
    { /* copy including NUL */
    }
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strncat(char* dst, const char* src, size_t n)
{
    char* d = dst;
    while (*d != 0)
        ++d;
    size_t i = 0;
    while (i < n && src[i] != 0)
    {
        d[i] = src[i];
        ++i;
    }
    d[i] = 0;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strchr(const char* s, int c)
{
    const char ch = (char)c;
    for (;; ++s)
    {
        if (*s == ch)
            return (char*)s; /* per POSIX: strchr may match the NUL */
        if (*s == 0)
            return (char*)0;
    }
}

/* ------------------------------------------------------------------
 * Wide string intrinsics (UTF-16LE)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NO_BUILTIN_WCS size_t wcslen(const wchar_t16* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

__declspec(dllexport) NO_BUILTIN_WCS int wcscmp(const wchar_t16* a, const wchar_t16* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    /* u16 difference cast to int (matches MS wcscmp). */
    return (int)*a - (int)*b;
}

__declspec(dllexport) NO_BUILTIN_WCS wchar_t16* wcscpy(wchar_t16* dst, const wchar_t16* src)
{
    wchar_t16* d = dst;
    while ((*d++ = *src++) != 0)
    { /* copy including NUL16 */
    }
    return dst;
}

__declspec(dllexport) NO_BUILTIN_WCS wchar_t16* wcschr(const wchar_t16* s, wchar_t16 c)
{
    for (;; ++s)
    {
        if (*s == c)
            return (wchar_t16*)s;
        if (*s == 0)
            return (wchar_t16*)0;
    }
}

/* Additional pure-logic intrinsics commonly imported by MSVC PEs. */

__declspec(dllexport) NO_BUILTIN_STR int strncmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca != cb)
            return (int)ca - (int)cb;
        if (ca == 0)
            return 0;
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_STR char* strncpy(char* dst, const char* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = 0;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strrchr(const char* s, int c)
{
    const char ch = (char)c;
    const char* last = (const char*)0;
    for (; *s; ++s)
        if (*s == ch)
            last = s;
    if (ch == 0)
        return (char*)s;
    return (char*)last;
}

__declspec(dllexport) NO_BUILTIN_STR char* strstr(const char* haystack, const char* needle)
{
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

__declspec(dllexport) size_t strspn(const char* s, const char* accept)
{
    size_t n = 0;
    for (; s[n]; ++n)
    {
        int found = 0;
        for (size_t j = 0; accept[j]; ++j)
            if (s[n] == accept[j])
            {
                found = 1;
                break;
            }
        if (!found)
            break;
    }
    return n;
}

__declspec(dllexport) size_t strcspn(const char* s, const char* reject)
{
    size_t n = 0;
    for (; s[n]; ++n)
    {
        for (size_t j = 0; reject[j]; ++j)
            if (s[n] == reject[j])
                return n;
    }
    return n;
}

__declspec(dllexport) char* strpbrk(const char* s, const char* accept)
{
    for (; *s; ++s)
        for (const char* a = accept; *a; ++a)
            if (*s == *a)
                return (char*)s;
    return (char*)0;
}

/* Memory intrinsics that aren't in the kernel stub page (which
 * provides memmove/memset/memcpy via flat aliases). msvcrt
 * imports often redirect through here for size_t signature. */
__declspec(dllexport) int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char* p = (const unsigned char*)a;
    const unsigned char* q = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i)
        if (p[i] != q[i])
            return (int)p[i] - (int)q[i];
    return 0;
}

__declspec(dllexport) const void* memchr(const void* s, int c, size_t n)
{
    const unsigned char* p = (const unsigned char*)s;
    const unsigned char ch = (unsigned char)c;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == ch)
            return (const void*)(p + i);
    return (const void*)0;
}

/* Wide variants. */

__declspec(dllexport) NO_BUILTIN_WCS int wcsncmp(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return (int)a[i] - (int)b[i];
        if (a[i] == 0)
            return 0;
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_WCS wchar_t16* wcsncpy(wchar_t16* dst, const wchar_t16* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = 0;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_WCS wchar_t16* wcsrchr(const wchar_t16* s, wchar_t16 c)
{
    const wchar_t16* last = (const wchar_t16*)0;
    for (; *s; ++s)
        if (*s == c)
            last = s;
    if (c == 0)
        return (wchar_t16*)s;
    return (wchar_t16*)last;
}

__declspec(dllexport) NO_BUILTIN_WCS wchar_t16* wcsstr(const wchar_t16* haystack, const wchar_t16* needle)
{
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

/* Character classification — MSVC apps call these instead of
 * the platform isXxx for locale-respecting paths. v0 has no
 * locale, so each routes to the C-locale answer. */
__declspec(dllexport) int isalpha(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
__declspec(dllexport) int isdigit(int c)
{
    return c >= '0' && c <= '9';
}
__declspec(dllexport) int isalnum(int c)
{
    return isalpha(c) || isdigit(c);
}
__declspec(dllexport) int isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
__declspec(dllexport) int isupper(int c)
{
    return c >= 'A' && c <= 'Z';
}
__declspec(dllexport) int islower(int c)
{
    return c >= 'a' && c <= 'z';
}
__declspec(dllexport) int isxdigit(int c)
{
    return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
__declspec(dllexport) int isprint(int c)
{
    return c >= ' ' && c < 0x7F;
}
__declspec(dllexport) int iscntrl(int c)
{
    return (c >= 0 && c < ' ') || c == 0x7F;
}
__declspec(dllexport) int ispunct(int c)
{
    return isprint(c) && !isalnum(c) && !isspace(c);
}
__declspec(dllexport) int tolower(int c)
{
    return isupper(c) ? c + ('a' - 'A') : c;
}
__declspec(dllexport) int toupper(int c)
{
    return islower(c) ? c - ('a' - 'A') : c;
}

/* Numeric parsing — atoi/atol/atoll. C-locale, base 10. */
__declspec(dllexport) int atoi(const char* s)
{
    if (!s)
        return 0;
    while (*s == ' ' || *s == '\t' || *s == '\n')
        ++s;
    int sign = 1;
    if (*s == '-')
    {
        sign = -1;
        ++s;
    }
    else if (*s == '+')
    {
        ++s;
    }
    int v = 0;
    while (*s >= '0' && *s <= '9')
    {
        v = v * 10 + (*s - '0');
        ++s;
    }
    return v * sign;
}

__declspec(dllexport) long atol(const char* s)
{
    return (long)atoi(s);
}

__declspec(dllexport) long long atoll(const char* s)
{
    if (!s)
        return 0;
    while (*s == ' ' || *s == '\t' || *s == '\n')
        ++s;
    int sign = 1;
    if (*s == '-')
    {
        sign = -1;
        ++s;
    }
    else if (*s == '+')
    {
        ++s;
    }
    long long v = 0;
    while (*s >= '0' && *s <= '9')
    {
        v = v * 10 + (long long)(*s - '0');
        ++s;
    }
    return v * sign;
}

__declspec(dllexport) NO_BUILTIN_STR int _stricmp(const char* a, const char* b)
{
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

__declspec(dllexport) NO_BUILTIN_STR int _strnicmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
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


/* abs / labs / llabs. */
__declspec(dllexport) int abs(int x)
{
    return x < 0 ? -x : x;
}
__declspec(dllexport) long labs(long x)
{
    return x < 0 ? -x : x;
}
__declspec(dllexport) long long llabs(long long x)
{
    return x < 0 ? -x : x;
}

/* qsort (median-of-three quicksort, in-place). */
typedef int (*qsort_cmp_t)(const void*, const void*);

static void qsort_swap(unsigned char* a, unsigned char* b, size_t size)
{
    while (size--)
    {
        unsigned char t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

__declspec(dllexport) void qsort(void* base, size_t nmemb, size_t size, qsort_cmp_t cmp)
{
    if (nmemb < 2 || size == 0)
        return;
    unsigned char* arr = (unsigned char*)base;
    /* Trivial insertion sort — fine for the smoke-test sizes. */
    for (size_t i = 1; i < nmemb; ++i)
        for (size_t j = i; j > 0; --j)
        {
            if (cmp(arr + (j - 1) * size, arr + j * size) <= 0)
                break;
            qsort_swap(arr + (j - 1) * size, arr + j * size, size);
        }
}

__declspec(dllexport) void* bsearch(const void* key, const void* base, size_t nmemb, size_t size, qsort_cmp_t cmp)
{
    if (nmemb == 0 || size == 0)
        return (void*)0;
    size_t lo = 0, hi = nmemb;
    const unsigned char* arr = (const unsigned char*)base;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int r = cmp(key, arr + mid * size);
        if (r == 0)
            return (void*)(arr + mid * size);
        if (r < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return (void*)0;
}

/* Wide → narrow / narrow → wide CRT functions (host CP-agnostic;
 * just byte-cast for low-ASCII inputs). */
__declspec(dllexport) size_t mbstowcs(wchar_t16* dst, const char* src, size_t n)
{
    if (src == 0)
        return 0;
    size_t i = 0;
    while (i < n && src[i] != 0)
    {
        if (dst != 0)
            dst[i] = (wchar_t16)(unsigned char)src[i];
        ++i;
    }
    if (dst != 0 && i < n)
        dst[i] = 0;
    return i;
}

__declspec(dllexport) size_t wcstombs(char* dst, const wchar_t16* src, size_t n)
{
    if (src == 0)
        return 0;
    size_t i = 0;
    while (i < n && src[i] != 0)
    {
        if (dst != 0)
            dst[i] = (char)(src[i] & 0xFF);
        ++i;
    }
    if (dst != 0 && i < n)
        dst[i] = 0;
    return i;
}

__declspec(dllexport) int _wtoi(const wchar_t16* s)
{
    if (s == 0)
        return 0;
    int sign = 1;
    int i = 0;
    while (s[i] == ' ' || s[i] == '\t')
        ++i;
    if (s[i] == '-')
    {
        sign = -1;
        ++i;
    }
    else if (s[i] == '+')
        ++i;
    int v = 0;
    while (s[i] >= '0' && s[i] <= '9')
    {
        v = v * 10 + (s[i] - '0');
        ++i;
    }
    return v * sign;
}

__declspec(dllexport) long _wtol(const wchar_t16* s)
{
    return (long)_wtoi(s);
}

__declspec(dllexport) long long _wtoll(const wchar_t16* s)
{
    if (s == 0)
        return 0;
    long long sign = 1;
    int i = 0;
    while (s[i] == ' ' || s[i] == '\t')
        ++i;
    if (s[i] == '-')
    {
        sign = -1;
        ++i;
    }
    else if (s[i] == '+')
        ++i;
    long long v = 0;
    while (s[i] >= '0' && s[i] <= '9')
    {
        v = v * 10 + (s[i] - '0');
        ++i;
    }
    return v * sign;
}

__declspec(dllexport) long wcstol(const wchar_t16* s, wchar_t16** end, int base)
{
    (void)base;
    if (end != 0)
        *end = (wchar_t16*)s;
    return (long)_wtoi(s);
}

__declspec(dllexport) unsigned long wcstoul(const wchar_t16* s, wchar_t16** end, int base)
{
    (void)base;
    if (end != 0)
        *end = (wchar_t16*)s;
    int i = 0;
    while (s[i] == ' ' || s[i] == '\t')
        ++i;
    unsigned long v = 0;
    while (s[i] >= '0' && s[i] <= '9')
    {
        v = v * 10 + (s[i] - '0');
        ++i;
    }
    return v;
}

/* _getmbcp — return CP_ACP. */
__declspec(dllexport) int _getmbcp(void)
{
    return 1252;
}

/* _putch — write a single byte via SYS_WRITE(fd=1). */
__declspec(dllexport) int _putch(int c)
{
    char ch = (char)(c & 0xFF);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)2) /* SYS_WRITE */, "D"((long long)1), "S"((long long)&ch), "d"((long long)1)
                     : "memory");
    return (rv == 1) ? c : -1;
}

__declspec(dllexport) int _putwch(unsigned short c)
{
    char ch = (char)(c & 0xFF);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)2) /* SYS_WRITE */, "D"((long long)1), "S"((long long)&ch), "d"((long long)1)
                     : "memory");
    return (rv == 1) ? c : -1;
}

__declspec(dllexport) int _kbhit(void)
{
    return 0;
}

static long long msvcrt_sys_write(int fd, const char* p, long long n);

__declspec(dllexport) int _cputs(const char* s)
{
    if (s == 0)
        return -1;
    int n = 0;
    while (s[n] != 0)
        ++n;
    return msvcrt_sys_write(1, s, n) == n ? 0 : -1;
}

/* signal — store handler in a static slot. Table is sized so the
 * highest valid Microsoft C signal id (SIGABRT = 22) fits — the
 * earlier 16-slot table SIG_ERR'd every signal(SIGABRT, ...) call
 * because 22 >= 16. The MSVC signal set tops out at SIGBREAK (= 21)
 * and SIGABRT (= 22); 32 leaves a comfortable margin for any
 * application-defined signals up to the POSIX RT range. */
typedef void (*duetos_sig_handler_t)(int);
#define DUETOS_SIG_MAX 32
static duetos_sig_handler_t g_sig_handlers[DUETOS_SIG_MAX];

__declspec(dllexport) duetos_sig_handler_t signal(int sig, duetos_sig_handler_t h)
{
    if (sig < 0 || sig >= DUETOS_SIG_MAX)
        return (duetos_sig_handler_t)(unsigned long long)-1; /* SIG_ERR */
    duetos_sig_handler_t prev = g_sig_handlers[sig];
    g_sig_handlers[sig] = h;
    return prev;
}

/* fopen / fclose / fread / fwrite / fseek / ftell / rewind / feof
 * — same SYS_FILE_OPEN-routed impl as ucrtbase.c, exported under
 * msvcrt for callers that import from the legacy DLL. */
typedef struct DUETOS_FILE_msvcrt
{
    long long handle; /* SYS_FILE_OPEN handle (-1 on error / EOF) */
    int eof;
    int err;
    int has_unget;
    unsigned char unget_ch;
    int _pad_unget;
} DUETOS_FILE;

/* Freestanding mirror of Process's cross-PE32/PE32+ opaque file-handle
 * predicate: low tag [0x100,0x10F], non-zero generation in bits 12..30. */
static int msvcrt_is_file_handle(long long handle)
{
    const unsigned long long raw = (unsigned long long)handle;
    const unsigned long long tag = raw & 0xFFFULL;
    const unsigned long long generation = raw >> 12;
    return raw <= 0x7FFFFFFFULL && generation != 0 && tag >= 0x100ULL && tag < 0x110ULL;
}

static long long msvcrt_norm_path(const char* in, char* out, int cap, int* is_rel_out)
{
    if (!in || !out || cap < 16)
        return 0;
    int i = 0;
    while ((in[i] == '\\' || in[i] == '/') && (in[i + 1] == '\\' || in[i + 1] == '/') && in[i + 2] == '?' &&
           (in[i + 3] == '\\' || in[i + 3] == '/'))
        i += 4;
    int o = 0;
    int rel = 1;
    if (((in[i] >= 'A' && in[i] <= 'Z') || (in[i] >= 'a' && in[i] <= 'z')) && in[i + 1] == ':')
    {
        char up = (in[i] >= 'a' && in[i] <= 'z') ? (char)(in[i] - 'a' + 'A') : in[i];
        int idx = (up < 'C') ? 0 : (up == 'X' ? 0 : (up - 'C'));
        const char* pfx = "/disk/";
        const int need_pfx = 6 + (idx >= 10 ? 2 : 1) + ((in[i + 2] != '\\' && in[i + 2] != '/') ? 1 : 0);
        if (o + need_pfx >= cap)
        {
            out[0] = 0;
            return 0;
        }
        for (int k = 0; pfx[k]; ++k)
            out[o++] = pfx[k];
        if (idx >= 10)
            out[o++] = (char)('0' + (idx / 10));
        out[o++] = (char)('0' + (idx % 10));
        i += 2;
        if (in[i] != '\\' && in[i] != '/')
            out[o++] = '/';
        rel = 0;
    }
    else if (in[i] == '/' || in[i] == '\\')
    {
        rel = 0;
    }
    while (rel && in[i] == '.' && (in[i + 1] == '/' || in[i + 1] == '\\'))
        i += 2;
    while (in[i] && o < cap - 1)
    {
        out[o++] = (in[i] == '\\') ? '/' : in[i];
        ++i;
    }
    if (in[i] != 0)
    {
        out[0] = 0;
        return 0;
    }
    out[o] = 0;
    if (is_rel_out)
        *is_rel_out = rel;
    return (long long)o;
}

#ifndef DUETOS_MSVCRT_HOST_TEST
static long long msvcrt_sys_open_raw(const char* p, long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)p), "S"(len)
                     : "memory");
    return msvcrt_is_file_handle(rv) ? rv : -1;
}

static long long msvcrt_sys_close_raw(long long h)
{
    long long disc;
    __asm__ volatile("int $0x80" : "=a"(disc) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    return disc;
}

static long long msvcrt_sys_seek_raw(long long h, long long off, long long whence)
{
    long long disc;
    __asm__ volatile("int $0x80"
                     : "=a"(disc)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(h), "S"(off), "d"(whence)
                     : "memory");
    return disc;
}

static long long msvcrt_sys_unlink_raw(const char* p, long long len)
{
    long long disc;
    __asm__ volatile("int $0x80"
                     : "=a"(disc)
                     : "a"((long long)143) /* SYS_FILE_UNLINK */, "D"((long long)p), "S"(len)
                     : "memory");
    return disc;
}

static long long msvcrt_sys_create_raw(const char* p, long long len)
{
    long long created;
    register long long init_len __asm__("r10") = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(created)
                     : "a"((long long)44) /* SYS_FILE_CREATE */, "D"((long long)p), "S"(len), "d"((long long)0),
                       "r"(init_len)
                     : "memory");
    return created;
}

static long long msvcrt_sys_truncate_raw(long long h, long long sz)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)232) /* SYS_FILE_TRUNCATE */, "D"(h), "S"(sz) : "memory");
    return rv;
}

static long long msvcrt_sys_heap_alloc_raw(long long sz)
{
    long long fp;
    __asm__ volatile("int $0x80" : "=a"(fp) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"(sz) : "memory");
    return fp;
}

static void msvcrt_sys_heap_free_raw(void* p)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
    (void)discard;
}
#endif /* !DUETOS_MSVCRT_HOST_TEST */

#define MSVCRT_OPEN_EXISTS (-2LL)

/* want_excl (_O_CREAT | _O_EXCL) refuses a name that exists already with
 * MSVCRT_OPEN_EXISTS; any other failure is -1. */
static long long msvcrt_open_or_create_path(const char* path, int want_create, int want_trunc, int want_append,
                                            int want_excl)
{
    char norm[256];
    int rel = 0;
    long long n = msvcrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
        return -1;
    char disk_path[264];
    int has_disk_path = 0;
    if (rel && n + 8 < (long long)sizeof(disk_path))
    {
        const char* d0 = "/disk/0/";
        int k = 0;
        for (; d0[k]; ++k)
            disk_path[k] = d0[k];
        for (int j = 0; j <= n; ++j)
            disk_path[k + j] = norm[j];
        has_disk_path = 1;
    }
    long long h = msvcrt_sys_open_raw(norm, n);
    if (h < 0 && has_disk_path)
        h = msvcrt_sys_open_raw(disk_path, n + 8);
    if (h >= 0)
    {
        if (want_excl)
        {
            (void)msvcrt_sys_close_raw(h);
            return MSVCRT_OPEN_EXISTS;
        }
        if (want_trunc)
        {
            /* Truncate in place on the resolved open handle — never unlink+recreate
             * (which creates a destructive data-loss window and drops the resolved
             * backing target for relative paths). */
            if (msvcrt_sys_truncate_raw(h, 0) != 0)
            {
                (void)msvcrt_sys_close_raw(h);
                return -1;
            }
            (void)msvcrt_sys_seek_raw(h, 0, 0);
            return h;
        }
        if (want_append)
            (void)msvcrt_sys_seek_raw(h, 0, 2);
        return h;
    }
    if (!want_create)
        return -1;
    long long created = msvcrt_sys_create_raw(norm, n);
    if (!msvcrt_is_file_handle(created) && has_disk_path)
        created = msvcrt_sys_create_raw(disk_path, n + 8);
    return msvcrt_is_file_handle(created) ? created : -1;
}

static DUETOS_FILE* msvcrt_alloc_file(long long h)
{
    long long fp = msvcrt_sys_heap_alloc_raw((long long)sizeof(DUETOS_FILE));
    if (fp == 0)
    {
        (void)msvcrt_sys_close_raw(h);
        return 0;
    }
    DUETOS_FILE* f = (DUETOS_FILE*)fp;
    f->handle = h;
    f->eof = 0;
    f->err = 0;
    f->has_unget = 0;
    f->unget_ch = 0;
    f->_pad_unget = 0;
    return f;
}

__declspec(dllexport) DUETOS_FILE* fopen(const char* path, const char* mode)
{
    if (path == 0)
        return 0;
    int want_create = 0, want_trunc = 0, want_append = 0;
    if (mode)
    {
        for (int i = 0; mode[i]; ++i)
        {
            if (mode[i] == 'w')
            {
                want_create = 1;
                want_trunc = 1;
            }
            else if (mode[i] == 'a')
            {
                want_create = 1;
                want_append = 1;
            }
        }
    }
    long long h = msvcrt_open_or_create_path(path, want_create, want_trunc, want_append, 0);
    if (!msvcrt_is_file_handle(h))
        return 0;
    return msvcrt_alloc_file(h);
}

static int iob_is_std(const void* f);

__declspec(dllexport) int fclose(DUETOS_FILE* f)
{
    if (f == 0)
        return -1;
    if (iob_is_std(f))
        return 0;
    long long h = f->handle;
    (void)msvcrt_sys_close_raw(h);
    /* Free f via SYS_HEAP_FREE (op 12). */
    msvcrt_sys_heap_free_raw(f);
    return 0;
}

__declspec(dllexport) size_t fread(void* buf, size_t size, size_t nmemb, DUETOS_FILE* f)
{
    if (f == 0 || buf == 0 || size == 0 || nmemb == 0 || iob_is_std(f))
        return 0;
    size_t total = size * nmemb;
    unsigned char* dst = (unsigned char*)buf;
    size_t done = 0;
    if (f->has_unget && done < total)
    {
        dst[done++] = f->unget_ch;
        f->has_unget = 0;
    }
    while (done < total)
    {
        long long got;
        __asm__ volatile("int $0x80"
                         : "=a"(got)
                         : "a"((long long)21) /* SYS_FILE_READ */, "D"(f->handle), "S"((long long)(dst + done)),
                           "d"((long long)(total - done))
                         : "memory");
        if (got <= 0)
        {
            f->eof = 1;
            break;
        }
        done += (size_t)got;
    }
    return done / size;
}

__declspec(dllexport) int fseek(DUETOS_FILE* f, long off, int whence)
{
    if (f == 0 || iob_is_std(f))
        return -1;
    if (whence == 1 && f->has_unget)
        --off;
    f->has_unget = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(f->handle), "S"((long long)off),
                       "d"((long long)whence)
                     : "memory");
    if (rv < 0)
        return -1;
    f->eof = 0;
    return 0;
}

__declspec(dllexport) long ftell(DUETOS_FILE* f)
{
    if (f == 0 || iob_is_std(f))
        return -1;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(f->handle), "S"((long long)0),
                       "d"((long long)1) /* SEEK_CUR=1 */
                     : "memory");
    if (rv < 0)
        return -1;
    if (f->has_unget && rv > 0)
        --rv;
    return (long)rv;
}

__declspec(dllexport) void rewind(DUETOS_FILE* f)
{
    fseek(f, 0, 0 /*SEEK_SET*/);
    if (f && !iob_is_std(f))
        f->eof = 0;
}

__declspec(dllexport) int feof(DUETOS_FILE* f)
{
    if (!f || iob_is_std(f))
        return 0;
    return f->eof;
}

__declspec(dllexport) int ferror(DUETOS_FILE* f)
{
    if (!f || iob_is_std(f))
        return 0;
    return f->err;
}

/* _aligned_malloc — round up to alignment boundary. */
/* GS-06 (CWE-763): _aligned_free used to blindly trust the back-pointer
 * stored at p-8, so a caller that passed a pointer it never got from
 * _aligned_malloc (or one whose header it corrupted) handed an arbitrary
 * value straight to SYS_HEAP_FREE. The kernel bounds the free to the
 * process's own heap, so the blast radius is the guest's OWN freelist —
 * but we can refuse the obviously-bogus case cheaply. Stash a magic just
 * below the back-pointer at malloc time and validate it at free time;
 * a mismatch means "not one of ours", so we drop the free. */
#define MSVCRT_ALIGNED_MAGIC 0x416C6E4D53564331ULL /* "AlnMSVC1" */

__declspec(dllexport) void* _aligned_malloc(size_t sz, size_t align)
{
    if (align < 16)
        align = 16;
    /* GS-05 (CWE-190): require a power-of-two alignment so ~(align - 1) is a
     * valid mask, and reject a size that would overflow the sz + align + 16
     * reservation below (e.g. _aligned_malloc(SIZE_MAX, 64)) rather than
     * wrapping to a tiny block the aligned store would then overrun. */
    if ((align & (align - 1)) != 0)
        return 0;
    if (sz > (size_t)-1 - align - 16)
        return 0;
    long long p;
    /* GS-06: reserve align + 16 extra so a 16-byte header (magic + the
     * original pointer) always fits below the aligned address, even when
     * the raw block is already aligned and the rounding gap is zero. */
    __asm__ volatile("int $0x80"
                     : "=a"(p)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)(sz + align + 16))
                     : "memory");
    if (p == 0)
        return 0;
    /* GS-06: round (p + 16) up to alignment so there are always >= 16
     * header bytes between the raw block and the returned pointer. */
    unsigned long long aligned = ((unsigned long long)p + 16 + align - 1) & ~(align - 1);
    /* Store the provenance magic at aligned-16 and the original ptr at
     * aligned-8, so _aligned_free can prove the header is one of ours. */
    *((unsigned long long*)(aligned - 16)) = MSVCRT_ALIGNED_MAGIC;
    *((unsigned long long*)(aligned - 8)) = (unsigned long long)p;
    return (void*)aligned;
}

__declspec(dllexport) void _aligned_free(void* p)
{
    if (p == 0)
        return;
    /* GS-06: validate the provenance magic before trusting the back-pointer.
     * A pointer that wasn't produced by _aligned_malloc (or whose header was
     * clobbered) won't carry the magic — drop the free rather than hand an
     * unvetted value to SYS_HEAP_FREE. */
    if (*((unsigned long long*)((unsigned char*)p - 16)) != MSVCRT_ALIGNED_MAGIC)
        return;
    unsigned long long orig = *((unsigned long long*)((unsigned char*)p - 8));
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)orig)
                     : "memory");
}

/* ==================================================================
 * C-runtime stdio (real, routed to SYS_WRITE / SYS_FILE_WRITE)
 *
 * Real Windows console exes (sort.exe, where.exe, hostname.exe)
 * import their stdio from msvcrt.dll — objdump confirms
 * `msvcrt.dll!__iob_func`, `msvcrt.dll!fprintf`,
 * `msvcrt.dll!_fileno`. They do `stdout = &__iob_func()[1]`,
 * `stderr = &__iob_func()[2]` and print via fprintf — which had
 * no flat thunk row, so output was swallowed by the catch-all
 * NO-OP. Implementing real exports here (preloaded-DLL EAT wins
 * over the flat thunk table) restores their console output.
 *
 * CRITICAL: classic msvcrt x64 sizeof(FILE) == 48. The exe adds
 * 0x30 (=48) per index after calling __iob_func, so the static
 * table's stride MUST be 48 bytes or stdout/stderr land on the
 * wrong entry. We store the route (0/1/2) in the first 8 bytes
 * and pad to 48.
 * ================================================================== */

typedef struct DUETOS_IOB_msvcrt
{
    long long route; /* 0 = stdin, 1 = stdout, 2 = stderr */
    long long pad[5];
} DUETOS_IOB;

_Static_assert(sizeof(DUETOS_IOB) == 48, "msvcrt FILE stride must be classic-msvcrt 48 bytes");

__declspec(dllexport) DUETOS_IOB _iob[3] = {{0, {0, 0, 0, 0, 0}}, {1, {0, 0, 0, 0, 0}}, {2, {0, 0, 0, 0, 0}}};

__declspec(dllexport) DUETOS_IOB* __iob_func(void)
{
    return &_iob[0];
}

/* Map a FILE* the exe handed us back to a route index (0/1/2).
 * The exe computes &__iob_func()[N] or &_iob[N] so the pointer should
 * land exactly on a 48-byte boundary; we CLAMP to 0..2 so a slightly
 * off pointer still prints rather than faulting. A pointer outside the
 * table band (a fopen FILE*, below) is reported as -1 by the caller,
 * which checks the band first. */
static int iob_route(const void* f)
{
    long long delta = (const char*)f - (const char*)&_iob[0];
    long long idx = delta / 48;
    if (idx < 0)
        idx = 0;
    if (idx > 2)
        idx = 2;
    return (int)idx;
}

/* True if f points inside the static _iob table (a std stream)
 * rather than at a heap FILE returned by fopen(). */
static int iob_is_std(const void* f)
{
    const char* base = (const char*)&_iob[0];
    const char* p = (const char*)f;
    return p >= base && p < base + sizeof(_iob);
}

/* Low-level: write n bytes to fd via SYS_WRITE (syscall 2), which takes at
 * most 4096 bytes a call. Returns the bytes taken. */
static long long msvcrt_sys_write(int fd, const char* p, long long n)
{
    long long done = 0;
    while (done < n)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)2) /* SYS_WRITE */, "D"((long long)fd), "S"((long long)(p + done)),
                           "d"(n - done)
                         : "memory");
        if (rv <= 0)
            break;
        done += rv;
    }
    return done;
}

/* fwrite: std streams (1/2) route to SYS_WRITE(fd=1); a heap
 * FILE* stores an opaque file handle in its first 8 bytes and routes
 * to SYS_FILE_WRITE (43). */
__declspec(dllexport) size_t fwrite(const void* ptr, size_t sz, size_t nmemb, void* f)
{
    if (!ptr || !f || sz == 0 || nmemb == 0)
        return 0;
    size_t total = sz * nmemb;
    if (iob_is_std(f))
    {
        /* stdin(0) silently drops on write; stdout/stderr -> fd 1. */
        if (iob_route(f) != 0)
            msvcrt_sys_write(1, (const char*)ptr, (long long)total);
        return nmemb;
    }
    /* Heap FILE* from this file's fopen(): handle is first 8 bytes. */
    DUETOS_FILE* fp = (DUETOS_FILE*)f;
    if (msvcrt_is_file_handle(fp->handle))
    {
        const unsigned char* p = (const unsigned char*)ptr;
        size_t done = 0;
        while (done < total)
        {
            long long rv;
            __asm__ volatile("int $0x80"
                             : "=a"(rv)
                             : "a"((long long)43) /* SYS_FILE_WRITE */, "D"(fp->handle), "S"((long long)(p + done)),
                               "d"((long long)(total - done))
                             : "memory");
            if (rv <= 0)
            {
                fp->err = 1;
                break;
            }
            done += (size_t)rv;
        }
        return done / sz;
    }
    return 0;
}

__declspec(dllexport) int fputs(const char* s, void* f)
{
    if (!s || !f)
        return -1;
    size_t n = 0;
    while (s[n])
        ++n;
    if (fwrite(s, 1, n, f) != n)
        return -1;
    return 0;
}

__declspec(dllexport) int fputc(int c, void* f)
{
    char b = (char)c;
    if (fwrite(&b, 1, 1, f) != 1)
        return -1;
    return c;
}

__declspec(dllexport) int puts(const char* s)
{
    if (!s)
        s = "(null)";
    size_t n = 0;
    while (s[n])
        ++n;
    msvcrt_sys_write(1, s, (long long)n);
    msvcrt_sys_write(1, "\n", 1);
    return (int)n + 1;
}

/* Streams are unbuffered (every write hits the syscall directly),
 * so fflush is a no-op success. */
__declspec(dllexport) int fflush(void* f)
{
    (void)f;
    return 0;
}

/* _fileno: return the std-stream index (0/1/2) for a std FILE*,
 * or the kernel handle for a heap FILE*. */
__declspec(dllexport) int _fileno(void* f)
{
    if (!f)
        return -1;
    if (iob_is_std(f))
        return iob_route(f);
    return (int)((DUETOS_FILE*)f)->handle;
}

/* _get_osfhandle: map a CRT fd (0/1/2) to the Win32 std
 * pseudo-handle DWORDs (-10/-11/-12). Other fds: pass through. */
__declspec(dllexport) long long _get_osfhandle(int fd)
{
    switch (fd)
    {
    case 0:
        return -10;
    case 1:
        return -11;
    case 2:
        return -12;
    default:
        return (long long)fd;
    }
}

/* ------------------------------------------------------------------
 * Minimal printf family (ported from ucrtbase.c vfmt — the DLLs
 * are independent freestanding TUs that duplicate helpers; do NOT
 * cross-call). Supports %d/i/u/x/X/p/s/c/%, width (space or 0
 * pad) and l/ll/z length modifiers. No float, no %n, no locale.
 * ------------------------------------------------------------------ */

static int msvcrt_emit_char(char* buf, size_t cap, size_t* pos, char c)
{
    if (buf && *pos + 1 < cap)
        buf[*pos] = c;
    (*pos)++;
    return 1;
}

static void msvcrt_emit_str(char* buf, size_t cap, size_t* pos, const char* s, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        msvcrt_emit_char(buf, cap, pos, s[i]);
}

static void msvcrt_emit_pad(char* buf, size_t cap, size_t* pos, int width, int printed, char fill)
{
    while (printed < width)
    {
        msvcrt_emit_char(buf, cap, pos, fill);
        ++printed;
    }
}

static int msvcrt_fmt_int(char* tmp, unsigned long long v, int base, int upper)
{
    int n = 0;
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (v == 0)
    {
        tmp[n++] = '0';
        return n;
    }
    while (v)
    {
        tmp[n++] = digits[v % (unsigned)base];
        v /= (unsigned)base;
    }
    return n;
}

#define va_list __builtin_va_list
#define va_start __builtin_va_start
#define va_end __builtin_va_end
#define va_arg_ptr(ap, type) (__builtin_va_arg(ap, type))

/* Emit one Unicode scalar as UTF-8. The wide printf family formats into
 * a narrow UTF-8 scratch buffer (see msvcrt_vfmt_ex with wide=1) and
 * msvcrt_utf8_to_utf16 widens the result, so every UTF-16 argument
 * survives the round trip. */
static void msvcrt_emit_utf8(char* buf, size_t cap, size_t* pos, unsigned cp)
{
    if (cp < 0x80u)
    {
        msvcrt_emit_char(buf, cap, pos, (char)cp);
    }
    else if (cp < 0x800u)
    {
        msvcrt_emit_char(buf, cap, pos, (char)(0xC0u | (cp >> 6)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | (cp & 0x3Fu)));
    }
    else if (cp < 0x10000u)
    {
        msvcrt_emit_char(buf, cap, pos, (char)(0xE0u | (cp >> 12)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | (cp & 0x3Fu)));
    }
    else
    {
        msvcrt_emit_char(buf, cap, pos, (char)(0xF0u | (cp >> 18)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        msvcrt_emit_char(buf, cap, pos, (char)(0x80u | (cp & 0x3Fu)));
    }
}

/* Decode the UTF-16 scalar at s (s[0] != 0). Returns the units consumed
 * (1 or 2); a lone surrogate decodes to U+FFFD. */
static int msvcrt_utf16_next(const wchar_t16* s, unsigned* cp)
{
    const unsigned u = s[0];
    if (u >= 0xD800u && u <= 0xDBFFu && s[1] >= 0xDC00u && s[1] <= 0xDFFFu)
    {
        *cp = 0x10000u + ((u - 0xD800u) << 10) + (unsigned)(s[1] - 0xDC00u);
        return 2;
    }
    *cp = (u >= 0xD800u && u <= 0xDFFFu) ? 0xFFFDu : u;
    return 1;
}

/* Narrow a UTF-16 format string to UTF-8 (NUL-terminated, truncated at
 * a whole-character boundary to fit `cap` bytes). */
static void msvcrt_wfmt_to_utf8(const wchar_t16* wfmt, char* out, size_t cap)
{
    size_t pos = 0;
    size_t wi = 0;
    while (wfmt[wi])
    {
        unsigned cp;
        const int units = msvcrt_utf16_next(wfmt + wi, &cp);
        size_t need = 4;
        if (cp < 0x80u)
            need = 1;
        else if (cp < 0x800u)
            need = 2;
        else if (cp < 0x10000u)
            need = 3;
        if (pos + need + 1 > cap)
            break;
        size_t scratch = 0;
        char tmp[4];
        msvcrt_emit_utf8(tmp, sizeof(tmp) + 1, &scratch, cp);
        for (size_t k = 0; k < need; ++k)
            out[pos++] = tmp[k];
        wi += (size_t)units;
    }
    out[pos] = 0;
}

/* Widen UTF-8 produced by the wide formatter into UTF-16. Writes at
 * most cap-1 units plus a NUL, never splits a surrogate pair, drops a
 * truncated trailing sequence, and returns the units written. */
static size_t msvcrt_utf8_to_utf16(const char* s, size_t n, wchar_t16* out, size_t cap)
{
    size_t o = 0;
    size_t i = 0;
    while (i < n && cap > 0)
    {
        const unsigned b0 = (unsigned char)s[i];
        unsigned cp = b0;
        size_t len = 1;
        if (b0 >= 0xF0u)
        {
            len = 4;
            cp = b0 & 0x07u;
        }
        else if (b0 >= 0xE0u)
        {
            len = 3;
            cp = b0 & 0x0Fu;
        }
        else if (b0 >= 0xC0u)
        {
            len = 2;
            cp = b0 & 0x1Fu;
        }
        if (i + len > n)
            break;
        for (size_t k = 1; k < len; ++k)
            cp = (cp << 6) | ((unsigned char)s[i + k] & 0x3Fu);
        const size_t units = cp >= 0x10000u ? 2 : 1;
        if (o + units + 1 > cap)
            break;
        if (units == 2)
        {
            cp -= 0x10000u;
            out[o++] = (wchar_t16)(0xD800u + (cp >> 10));
            out[o++] = (wchar_t16)(0xDC00u + (cp & 0x3FFu));
        }
        else
        {
            out[o++] = (wchar_t16)cp;
        }
        i += len;
    }
    if (cap > 0)
        out[o] = 0;
    return o;
}

/* Narrow-argument byte in the wide formatter: bytes >= 0x80 are
 * Latin-1 / ACP characters, so they widen to U+0080..U+00FF. In the
 * narrow formatter the byte passes through untouched. */
static void msvcrt_emit_arg_byte(char* buf, size_t cap, size_t* pos, char c, int wide)
{
    if (wide && (unsigned char)c >= 0x80u)
        msvcrt_emit_utf8(buf, cap, pos, (unsigned char)c);
    else
        msvcrt_emit_char(buf, cap, pos, c);
}

/* An integer from its `n` digits in `rev` (lowest first). The precision is the
 * least number of digits and switches zero padding off. */
static void msvcrt_emit_int(char* buf, size_t cap, size_t* pos, int n, const char* rev, int neg, int width, int prec,
                            int left, char pad)
{
    if (prec == 0 && n == 1 && rev[0] == '0')
        n = 0;
    const int zeros = prec > n ? prec - n : 0;
    const int total = n + zeros + (neg ? 1 : 0);
    const int pad_zero = pad == '0' && !left && prec < 0;
    if (!left && !pad_zero)
        msvcrt_emit_pad(buf, cap, pos, width, total, ' ');
    if (neg)
        msvcrt_emit_char(buf, cap, pos, '-');
    if (pad_zero)
        msvcrt_emit_pad(buf, cap, pos, width, total, '0');
    for (int i = 0; i < zeros; ++i)
        msvcrt_emit_char(buf, cap, pos, '0');
    for (int i = n - 1; i >= 0; --i)
        msvcrt_emit_char(buf, cap, pos, rev[i]);
    if (left)
        msvcrt_emit_pad(buf, cap, pos, width, total, ' ');
}

/* wide == 0: narrow printf semantics (%s = char*, %ls / %S = wchar_t16*).
 * wide == 1: wide printf semantics for the UTF-8 scratch pass (%s / %ls /
 * %c are UTF-16 arguments, %hs / %S / %C are narrow). */
static int msvcrt_vfmt_ex(char* buf, size_t cap, const char* fmt, va_list ap, int wide)
{
    size_t pos = 0;
    while (*fmt)
    {
        if (*fmt != '%')
        {
            msvcrt_emit_char(buf, cap, &pos, *fmt++);
            continue;
        }
        ++fmt;
        int left = 0;
        char pad = ' ';
        while (*fmt == '-' || *fmt == '0' || *fmt == '+' || *fmt == ' ')
        {
            if (*fmt == '-')
                left = 1;
            else if (*fmt == '0')
                pad = '0';
            ++fmt;
        }
        if (left)
            pad = ' ';
        int width = 0;
        if (*fmt == '*')
        {
            width = va_arg_ptr(ap, int);
            if (width < 0)
            {
                left = 1;
                width = (int)(0u - (unsigned)width);
            }
            ++fmt;
        }
        else
        {
            while (*fmt >= '0' && *fmt <= '9')
                width = width < 100000000 ? width * 10 + (*fmt++ - '0') : (++fmt, width);
        }
        int prec = -1;
        if (*fmt == '.')
        {
            ++fmt;
            if (*fmt == '*')
            {
                prec = va_arg_ptr(ap, int);
                if (prec > 100000000)
                    prec = 100000000; /* more digits than any field holds; the padding below stays in range */
                ++fmt;
            }
            else
            {
                prec = 0;
                while (*fmt >= '0' && *fmt <= '9')
                    prec = prec < 100000000 ? prec * 10 + (*fmt++ - '0') : (++fmt, prec);
            }
        }
        int mod = 0; /* 0=int, 1=long, 2=long long, 3=size_t */
        int hflag = 0;
        int wflag = 0;
        if (*fmt == 'h')
        {
            hflag = 1;
            ++fmt;
            if (*fmt == 'h')
            {
                hflag = 2;
                ++fmt;
            }
        }
        else if (*fmt == 'w')
        {
            wflag = 1;
            ++fmt;
        }
        else if (*fmt == 'I')
        {
            ++fmt;
            if (fmt[0] == '6' && fmt[1] == '4')
            {
                mod = 2;
                fmt += 2;
            }
            else if (fmt[0] == '3' && fmt[1] == '2')
            {
                mod = 0;
                fmt += 2;
            }
            else
            {
                mod = 3;
            }
        }
        else if (*fmt == 'l')
        {
            mod = 1;
            ++fmt;
            if (*fmt == 'l')
            {
                mod = 2;
                ++fmt;
            }
        }
        else if (*fmt == 'z')
        {
            mod = 3;
            ++fmt;
        }
        char spec = *fmt++;
        if (spec == 0)
            break;
        char tmp[32];
        switch (spec)
        {
        case 'c':
        case 'C':
        {
            /* Argument is UTF-16 for %lc / %wc, and for the plain %c
             * of the wide family; %C and %hc flip the default. */
            int arg_wide = (spec == 'C') ? !wide : wide;
            if (mod == 1 || wflag)
                arg_wide = 1;
            if (hflag)
                arg_wide = 0;
            const int raw = va_arg_ptr(ap, int);
            if (!left)
                msvcrt_emit_pad(buf, cap, &pos, width, 1, pad);
            if (arg_wide)
                msvcrt_emit_utf8(buf, cap, &pos, (unsigned)(wchar_t16)raw);
            else
                msvcrt_emit_arg_byte(buf, cap, &pos, (char)raw, wide);
            if (left)
                msvcrt_emit_pad(buf, cap, &pos, width, 1, ' ');
            break;
        }
        case 's':
        case 'S':
        {
            int arg_wide = (spec == 'S') ? !wide : wide;
            if (mod == 1 || wflag)
                arg_wide = 1;
            if (hflag)
                arg_wide = 0;
            if (arg_wide)
            {
                const wchar_t16* ws = va_arg_ptr(ap, const wchar_t16*);
                static const wchar_t16 kNullW[] = {'(', 'n', 'u', 'l', 'l', ')', 0};
                if (!ws)
                    ws = kNullW;
                /* Width and precision count UTF-16 units, as on Windows. The
                 * field need not end with a NUL, so no unit past the
                 * precision is read, not even to complete a pair. */
                size_t units = 0;
                while ((prec < 0 || units < (size_t)prec) && ws[units])
                    ++units;
                if (!left)
                    msvcrt_emit_pad(buf, cap, &pos, width, (int)units, pad);
                for (size_t u = 0; u < units;)
                {
                    const wchar_t16 pair[2] = {ws[u], u + 1u < units ? ws[u + 1u] : (wchar_t16)0};
                    unsigned cp;
                    u += (size_t)msvcrt_utf16_next(pair, &cp);
                    msvcrt_emit_utf8(buf, cap, &pos, cp);
                }
                if (left)
                    msvcrt_emit_pad(buf, cap, &pos, width, (int)units, ' ');
                break;
            }
            const char* s = va_arg_ptr(ap, const char*);
            if (!s)
                s = "(null)";
            size_t n = 0;
            while ((prec < 0 || (int)n < prec) && s[n])
                ++n;
            if (!left)
                msvcrt_emit_pad(buf, cap, &pos, width, (int)n, pad);
            for (size_t k = 0; k < n; ++k)
                msvcrt_emit_arg_byte(buf, cap, &pos, s[k], wide);
            if (left)
                msvcrt_emit_pad(buf, cap, &pos, width, (int)n, ' ');
            break;
        }
        case 'd':
        case 'i':
        {
            long long v;
            if (mod == 2)
                v = va_arg_ptr(ap, long long);
            else if (mod == 3)
                v = (long long)va_arg_ptr(ap, size_t);
            else if (mod == 1)
                v = va_arg_ptr(ap, long);
            else
                v = va_arg_ptr(ap, int);
            if (hflag == 1)
                v = (short)v;
            else if (hflag == 2)
                v = (signed char)v;
            int neg = 0;
            unsigned long long u;
            if (v < 0)
            {
                neg = 1;
                u = (unsigned long long)(-v);
            }
            else
                u = (unsigned long long)v;
            msvcrt_emit_int(buf, cap, &pos, msvcrt_fmt_int(tmp, u, 10, 0), tmp, neg, width, prec, left, pad);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        {
            unsigned long long v;
            if (mod == 2)
                v = va_arg_ptr(ap, unsigned long long);
            else if (mod == 3)
                v = va_arg_ptr(ap, size_t);
            else if (mod == 1)
                v = va_arg_ptr(ap, unsigned long);
            else
                v = va_arg_ptr(ap, unsigned int);
            if (hflag == 1)
                v = (unsigned short)v;
            else if (hflag == 2)
                v = (unsigned char)v;
            int base = (spec == 'u') ? 10 : 16;
            int upper = (spec == 'X');
            msvcrt_emit_int(buf, cap, &pos, msvcrt_fmt_int(tmp, v, base, upper), tmp, 0, width, prec, left, pad);
            break;
        }
        case 'p':
        {
            unsigned long long v = (unsigned long long)va_arg_ptr(ap, void*);
            msvcrt_emit_str(buf, cap, &pos, "0x", 2);
            int n = msvcrt_fmt_int(tmp, v, 16, 0);
            for (int i = n - 1; i >= 0; --i)
                msvcrt_emit_char(buf, cap, &pos, tmp[i]);
            break;
        }
        case '%':
            msvcrt_emit_char(buf, cap, &pos, '%');
            break;
        default:
            msvcrt_emit_char(buf, cap, &pos, '%');
            msvcrt_emit_char(buf, cap, &pos, spec);
            break;
        }
    }
    if (buf && cap > 0)
        buf[pos < cap ? pos : cap - 1] = 0;
    return (int)pos;
}

static int msvcrt_vfmt(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return msvcrt_vfmt_ex(buf, cap, fmt, ap, 0);
}

/* ------------------------------------------------------------------
 * Uncapped formatting for the stream / wide printf family.
 *
 * The formatter counts the full length even when it truncates, so a
 * call formats into the caller's stack scratch first; output that does
 * not fit is formatted again, from a va_copy, into an exact-size
 * SYS_HEAP_ALLOC block, and msvcrt_sys_write repeats until the console
 * has all of it. Nothing is truncated; only a failed
 * allocation (reported as -1, with the stack prefix still written)
 * limits a call. Ownership: the heap block belongs to the MsvcrtText
 * and is freed by msvcrt_text_release.
 * ------------------------------------------------------------------ */

typedef struct
{
    char* p;
    int n;    /* bytes in p (excluding NUL); -1 when the full text could not be produced */
    int heap; /* p came from msvcrt_scratch_alloc */
} MsvcrtText;

static void* msvcrt_scratch_alloc(size_t n)
{
    long long p;
    __asm__ volatile("int $0x80" : "=a"(p) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)n) : "memory");
    return (void*)p;
}

static void msvcrt_scratch_free(void* p)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
}

static void msvcrt_text_release(MsvcrtText* t)
{
    if (t->heap && t->p)
        msvcrt_scratch_free(t->p);
    t->p = (char*)0;
    t->heap = 0;
}

static MsvcrtText msvcrt_vfmt_full(char* stack, size_t cap, const char* fmt, va_list ap, int wide)
{
    MsvcrtText t;
    va_list again;
    __builtin_va_copy(again, ap);
    const int n = msvcrt_vfmt_ex(stack, cap, fmt, ap, wide);
    t.p = stack;
    t.n = n;
    t.heap = 0;
    if (n < 0 || (size_t)n < cap)
    {
        /* Fits, or the text is longer than INT_MAX (msvcrt_vfmt_ex's
         * byte count wrapped negative): never size a buffer from that
         * count, where (size_t)n + 1 would wrap too. The stack holds the
         * first cap-1 bytes, as on an allocation failure. */
        if (n < 0)
            t.n = -1;
        va_end(again);
        return t;
    }
    char* big = (char*)msvcrt_scratch_alloc((size_t)n + 1u);
    if (!big)
    {
        va_end(again);
        t.n = -1; /* stack holds the first cap-1 bytes */
        return t;
    }
    (void)msvcrt_vfmt_ex(big, (size_t)n + 1u, fmt, again, wide);
    va_end(again);
    t.p = big;
    t.heap = 1;
    return t;
}

/* UTF-8 bytes the narrowed form of `wfmt` needs (excluding the NUL). */
static size_t msvcrt_wfmt_utf8_len(const wchar_t16* wfmt)
{
    size_t bytes = 0;
    size_t wi = 0;
    while (wfmt[wi])
    {
        unsigned cp;
        wi += (size_t)msvcrt_utf16_next(wfmt + wi, &cp);
        bytes += (cp < 0x80u) ? 1u : (cp < 0x800u) ? 2u : (cp < 0x10000u) ? 3u : 4u;
    }
    return bytes;
}

/* Narrow a whole wide format: into `stack` when it fits, else into a
 * heap block (t.heap). t.n == -1 when the allocation failed (the stack
 * copy is then the truncated prefix). */
static MsvcrtText msvcrt_wfmt_full(const wchar_t16* wfmt, char* stack, size_t cap)
{
    MsvcrtText t;
    const size_t need = msvcrt_wfmt_utf8_len(wfmt) + 1u;
    t.p = stack;
    t.heap = 0;
    t.n = 0;
    if (need > cap)
    {
        char* big = (char*)msvcrt_scratch_alloc(need);
        if (big)
        {
            t.p = big;
            t.heap = 1;
            cap = need;
        }
        else
        {
            t.n = -1;
        }
    }
    msvcrt_wfmt_to_utf8(wfmt, t.p, cap);
    return t;
}

/* Emit formatted text to a stream (fwrite) or the console (f == 0);
 * returns the printf result. */
static int msvcrt_emit_text(void* f, MsvcrtText* t, size_t stack_cap)
{
    const int full = t->n;
    const size_t len = (full >= 0) ? (size_t)full : (stack_cap > 0 ? stack_cap - 1u : 0u);
    if (f)
        fwrite(t->p, 1, len, f);
    else
        msvcrt_sys_write(1, t->p, (long long)len);
    msvcrt_text_release(t);
    return full;
}

__declspec(dllexport) int vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return msvcrt_vfmt(buf, cap, fmt, ap);
}

__declspec(dllexport) int _vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return msvcrt_vfmt(buf, cap, fmt, ap);
}

__declspec(dllexport) int snprintf(char* buf, size_t cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = msvcrt_vfmt(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int vfprintf(void* f, const char* fmt, va_list ap)
{
    if (!f || !fmt)
        return -1;
    char buf[1024];
    MsvcrtText t = msvcrt_vfmt_full(buf, sizeof(buf), fmt, ap, 0);
    return msvcrt_emit_text(f, &t, sizeof(buf));
}

__declspec(dllexport) int fprintf(void* f, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vfprintf(f, fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int vprintf(const char* fmt, va_list ap)
{
    if (!fmt)
        return -1;
    char buf[1024];
    MsvcrtText t = msvcrt_vfmt_full(buf, sizeof(buf), fmt, ap, 0);
    return msvcrt_emit_text((void*)0, &t, sizeof(buf));
}

__declspec(dllexport) int printf(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

/* _vsnwprintf - wide printf. The UTF-16 format is narrowed to UTF-8,
 * formatted with the wide-semantics pass (%s / %ls / %c take UTF-16
 * arguments, %hs / %S / %C take narrow ones), and the UTF-8 result is
 * widened back, so non-ASCII literals and arguments round-trip. Format
 * and output are uncapped (msvcrt_wfmt_full / msvcrt_vfmt_full spill
 * to the heap past the stack scratch); only `cap` bounds the result. */
__declspec(dllexport) int _vsnwprintf(wchar_t16* buf, size_t cap, const wchar_t16* wfmt, va_list ap)
{
    if (!buf || cap == 0 || !wfmt)
        return 0;
    char nfmt_stack[512];
    MsvcrtText fmt = msvcrt_wfmt_full(wfmt, nfmt_stack, sizeof(nfmt_stack));
    if (fmt.n < 0)
    {
        msvcrt_text_release(&fmt);
        buf[0] = 0;
        return -1;
    }
    char nbuf[1024];
    MsvcrtText out = msvcrt_vfmt_full(nbuf, sizeof(nbuf), fmt.p, ap, 1);
    msvcrt_text_release(&fmt);
    if (out.n < 0)
    {
        msvcrt_text_release(&out);
        buf[0] = 0;
        return -1;
    }
    const int units = (int)msvcrt_utf8_to_utf16(out.p, (size_t)out.n, buf, cap);
    msvcrt_text_release(&out);
    return units;
}

/* Re-export memcpy/memmove/memset from msvcrt — vcruntime140 already
 * has them, but mingw-w64 imports memcpy/memmove via msvcrt by
 * default. Without these msvcrt-exported names, link-time mingw
 * runtime fallbacks fall back to NO-OP catch-all. */
__declspec(dllexport) void* memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}

__declspec(dllexport) void* memmove(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d < s)
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
    else
        for (size_t i = n; i > 0; --i)
            d[i - 1] = s[i - 1];
    return dst;
}

__declspec(dllexport) void* memset(void* dst, int c, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    unsigned char b = (unsigned char)c;
    for (size_t i = 0; i < n; ++i)
        d[i] = b;
    return dst;
}

/* ------------------------------------------------------------------
 * CRT startup, thread, fd/file, stat, locale, time, string helpers
 * needed by MinGW/MSVC apps (git-askyesno, antiword, bzip2, 7z,
 * 7zG, sort, winver). Reads process proc-env at 0x65000000.
 * ------------------------------------------------------------------ */

#define MSVCRT_PROC_ENV_ARGC_VA 0x0000000065000000ULL
#define MSVCRT_PROC_ENV_ARGV_PTR_VA 0x0000000065000008ULL
#define MSVCRT_PROC_ENV_COMMODE_VA 0x0000000065000200ULL
#define MSVCRT_PROC_ENV_FMODE_VA 0x0000000065000204ULL
#define MSVCRT_PROC_ENV_WARGV_PTR_VA 0x0000000065000700ULL
#define MSVCRT_PROC_ENV_WENVIRON_PTR_VA 0x0000000065000710ULL
#define MSVCRT_PROC_ENV_ENVIRON_PTR_VA 0x0000000065000718ULL

typedef unsigned long long msvcrt_uintptr_t;

__declspec(dllexport) int __getmainargs(int* p_argc, char*** p_argv, char*** p_env, int do_wildcard, void* start_info)
{
    (void)do_wildcard;
    (void)start_info;
    if (p_argc)
        *p_argc = *(int*)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ARGC_VA;
    if (p_argv)
        *p_argv = *(char***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ARGV_PTR_VA;
    if (p_env)
        *p_env = *(char***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ENVIRON_PTR_VA;
    return 0;
}

__declspec(dllexport) int __wgetmainargs(int* p_argc, wchar_t16*** p_wargv, wchar_t16*** p_wenv, int do_wildcard,
                                         void* start_info)
{
    (void)do_wildcard;
    (void)start_info;
    if (p_argc)
        *p_argc = *(int*)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ARGC_VA;
    if (p_wargv)
        *p_wargv = *(wchar_t16***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_WARGV_PTR_VA;
    if (p_wenv)
        *p_wenv = *(wchar_t16***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_WENVIRON_PTR_VA;
    return 0;
}

__declspec(dllexport) int* __p___argc(void)
{
    return (int*)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ARGC_VA;
}

__declspec(dllexport) char*** __p___argv(void)
{
    return (char***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_ARGV_PTR_VA;
}

__declspec(dllexport) wchar_t16*** __p___wargv(void)
{
    return (wchar_t16***)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_WARGV_PTR_VA;
}

__declspec(dllexport) int* __p__commode(void)
{
    return (int*)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_COMMODE_VA;
}

__declspec(dllexport) int* __p__fmode(void)
{
    return (int*)(msvcrt_uintptr_t)MSVCRT_PROC_ENV_FMODE_VA;
}

__declspec(dllexport) int atexit(void (*func)(void))
{
    (void)func;
    return 0;
}

__declspec(dllexport) int setvbuf(void* f, char* buf, int mode, size_t size)
{
    (void)f;
    (void)buf;
    (void)mode;
    (void)size;
    return 0;
}

__declspec(dllexport) void setbuf(void* f, char* buf)
{
    (void)f;
    (void)buf;
}

__declspec(dllexport) void clearerr(void* f)
{
    if (f && !iob_is_std(f))
    {
        DUETOS_FILE* fp = (DUETOS_FILE*)f;
        fp->eof = 0;
        fp->err = 0;
    }
}

__declspec(dllexport) void _lock_file(void* f)
{
    (void)f;
}

__declspec(dllexport) void _unlock_file(void* f)
{
    (void)f;
}

__declspec(dllexport) int putc(int c, void* f)
{
    return fputc(c, f);
}

__declspec(dllexport) int fgetc(void* f)
{
    if (!f || iob_is_std(f))
        return -1;
    unsigned char ch = 0;
    if (fread(&ch, 1, 1, (DUETOS_FILE*)f) != 1)
        return -1;
    return (int)ch;
}

__declspec(dllexport) int getc(void* f)
{
    return fgetc(f);
}

__declspec(dllexport) int ungetc(int c, void* f)
{
    if (!f || iob_is_std(f) || c == -1)
        return -1;
    DUETOS_FILE* fp = (DUETOS_FILE*)f;
    fp->has_unget = 1;
    fp->unget_ch = (unsigned char)c;
    fp->eof = 0;
    return (int)(unsigned char)c;
}

__declspec(dllexport) char* fgets(char* buf, int n, void* f)
{
    if (!buf || n <= 1 || !f || iob_is_std(f))
        return 0;
    int i = 0;
    while (i < n - 1)
    {
        int ch = fgetc(f);
        if (ch == -1)
            break;
        buf[i++] = (char)ch;
        if (ch == '\n')
            break;
    }
    if (i == 0)
        return 0;
    buf[i] = 0;
    return buf;
}

__declspec(dllexport) int fgetpos(void* f, long long* pos)
{
    if (!f || !pos || iob_is_std(f))
        return -1;
    long p = ftell((DUETOS_FILE*)f);
    if (p < 0)
        return -1;
    *pos = (long long)p;
    return 0;
}

__declspec(dllexport) int fsetpos(void* f, const long long* pos)
{
    if (!f || !pos || iob_is_std(f))
        return -1;
    return fseek((DUETOS_FILE*)f, (long)*pos, 0);
}

static unsigned int g_msvcrt_tmp_counter = 0;

__declspec(dllexport) char* tmpnam(char* buf)
{
    static char internal_buf[32];
    char* dst = buf ? buf : internal_buf;
    const char pfx[] = "C:\\duet";
    int i = 0;
    for (; pfx[i]; ++i)
        dst[i] = pfx[i];
    unsigned int v = ++g_msvcrt_tmp_counter;
    const char hex[] = "0123456789ABCDEF";
    for (int j = 3; j >= 0; --j)
        dst[i++] = hex[(v >> (j * 4)) & 0xF];
    const char sfx[] = ".tmp";
    for (int k = 0; sfx[k]; ++k)
        dst[i++] = sfx[k];
    dst[i] = 0;
    return dst;
}

__declspec(dllexport) DUETOS_FILE* tmpfile(void)
{
    char name[32];
    tmpnam(name);
    return fopen(name, "w+b");
}

__declspec(dllexport) int remove(const char* path)
{
    if (!path)
        return -1;
    char norm[256];
    int rel = 0;
    long long n = msvcrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
        return -1;
    long long rv = msvcrt_sys_unlink_raw(norm, n);
    if ((unsigned long long)rv == 0xC0000034ULL /* STATUS_OBJECT_NAME_NOT_FOUND */ && rel && n + 8 < 264)
    {
        char dp[272];
        const char* d0 = "/disk/0/";
        int k = 0;
        for (; d0[k]; ++k)
            dp[k] = d0[k];
        for (int j = 0; j <= n; ++j)
            dp[k + j] = norm[j];
        rv = msvcrt_sys_unlink_raw(dp, n + 8);
    }
    return rv == 0 ? 0 : -1;
}

__declspec(dllexport) int _unlink(const char* path)
{
    return remove(path);
}

static long long msvcrt_fd_to_handle(int fd)
{
    if (fd == 0)
        return -10LL;
    if (fd == 1)
        return -11LL;
    if (fd == 2)
        return -12LL;
    return msvcrt_is_file_handle((long long)(unsigned int)fd) ? (long long)(unsigned int)fd : -1LL;
}

__declspec(dllexport) int _isatty(int fd)
{
    if (fd < 0 || fd > 2)
        return 0;
    long long inh = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(inh)
                     : "a"((long long)191) /* SYS_GET_INHERITED_STD */, "D"((long long)fd)
                     : "memory");
    return msvcrt_is_file_handle(inh) ? 0 : 1;
}

__declspec(dllexport) int _setmode(int fd, int mode)
{
    (void)fd;
    (void)mode;
    return 0x4000;
}

__declspec(dllexport) long long _open_osfhandle(long long osfhandle, int flags)
{
    (void)flags;
    if (osfhandle == -10LL)
        return 0;
    if (osfhandle == -11LL)
        return 1;
    if (osfhandle == -12LL)
        return 2;
    return msvcrt_is_file_handle(osfhandle) ? (long long)(unsigned int)osfhandle : -1LL;
}

__declspec(dllexport) int* _errno(void);

__declspec(dllexport) int _open(const char* path, int oflag, ...)
{
    if (!path)
        return -1;
    int want_create = (oflag & 0x0100) != 0;
    /* _O_TRUNC, only with write access. */
    int want_trunc = (oflag & 0x0200) != 0 && (oflag & 0x0003) != 0;
    int want_append = (oflag & 0x0008) != 0;
    int want_excl = want_create && (oflag & 0x0400) != 0;
    long long h = msvcrt_open_or_create_path(path, want_create, want_trunc, want_append, want_excl);
    if (!msvcrt_is_file_handle(h))
    {
        *_errno() = h == MSVCRT_OPEN_EXISTS ? 17 /* EEXIST */ : 2 /* ENOENT */;
        return -1;
    }
    return (int)h;
}

__declspec(dllexport) int _wopen(const wchar_t16* path, int oflag, ...)
{
    if (!path)
        return -1;
    /* A name with no byte form, or too long, names no file: a masked or cut
     * one would open another. */
    char ascii[256];
    if (Win32WidePathToNarrow(path, ascii, (int)sizeof(ascii)) < 0)
    {
        *_errno() = 2; /* ENOENT */
        return -1;
    }
    return _open(ascii, oflag);
}

__declspec(dllexport) int _read(int fd, void* buf, unsigned int count)
{
    long long h = msvcrt_fd_to_handle(fd);
    if (!msvcrt_is_file_handle(h) || !buf || count == 0)
        return count == 0 ? 0 : -1;
    unsigned char* dst = (unsigned char*)buf;
    unsigned int done = 0;
    while (done < count)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)21) /* SYS_FILE_READ */, "D"(h), "S"((long long)(dst + done)),
                           "d"((long long)(count - done))
                         : "memory");
        if (rv < 0)
            return done > 0 ? (int)done : -1;
        if (rv == 0)
            break;
        done += (unsigned int)rv;
    }
    return (int)done;
}

__declspec(dllexport) int _write(int fd, const void* buf, unsigned int count)
{
    if (!buf)
        return -1;
    if (fd == 1 || fd == 2)
    {
        msvcrt_sys_write(1, (const char*)buf, (long long)count);
        return (int)count;
    }
    long long h = msvcrt_fd_to_handle(fd);
    if (!msvcrt_is_file_handle(h))
        return -1;
    const unsigned char* p = (const unsigned char*)buf;
    unsigned int done = 0;
    while (done < count)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)43) /* SYS_FILE_WRITE */, "D"(h), "S"((long long)(p + done)),
                           "d"((long long)(count - done))
                         : "memory");
        if (rv <= 0)
            return done > 0 ? (int)done : -1;
        done += (unsigned int)rv;
    }
    return (int)done;
}

__declspec(dllexport) int _close(int fd)
{
    if (fd >= 0 && fd <= 2)
        return 0;
    long long h = msvcrt_fd_to_handle(fd);
    if (!msvcrt_is_file_handle(h))
        return -1;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    return rv == 0 ? 0 : -1;
}

__declspec(dllexport) long long _lseeki64(int fd, long long offset, int origin)
{
    long long h = msvcrt_fd_to_handle(fd);
    if (!msvcrt_is_file_handle(h))
        return -1LL;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(h), "S"(offset), "d"((long long)origin)
                     : "memory");
    return rv;
}

__declspec(dllexport) long _lseek(int fd, long offset, int origin)
{
    return (long)_lseeki64(fd, (long long)offset, origin);
}

__declspec(dllexport) DUETOS_FILE* _fdopen(int fd, const char* mode)
{
    (void)mode;
    if (fd >= 0 && fd <= 2)
        return (DUETOS_FILE*)&_iob[fd];
    long long h = msvcrt_fd_to_handle(fd);
    return msvcrt_is_file_handle(h) ? msvcrt_alloc_file(h) : 0;
}

__declspec(dllexport) long long _filelengthi64(int fd)
{
    long long h = msvcrt_fd_to_handle(fd);
    if (!msvcrt_is_file_handle(h))
        return -1LL;
    unsigned long long sz = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)24) /* SYS_FILE_FSTAT */, "D"(h), "S"((long long)&sz)
                     : "memory");
    return rv == 0 ? (long long)sz : -1LL;
}

struct msvcrt_stat64i32
{
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned int st_rdev;
    long st_size;
    long long st_atime;
    long long st_mtime;
    long long st_ctime;
};
#ifndef DUETOS_MSVCRT_HOST_TEST
_Static_assert(sizeof(struct msvcrt_stat64i32) == 48, "msvcrt _stat64i32 size");
#endif

struct msvcrt_stat64
{
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned int st_rdev;
    long long st_size;
    long long st_atime;
    long long st_mtime;
    long long st_ctime;
};
_Static_assert(sizeof(struct msvcrt_stat64) == 56, "msvcrt _stat64 size");

static long long msvcrt_query_attrs_syscall(const char* p, long long len, unsigned char fni[56])
{
    long long status = -1;
    register long long cap_reg __asm__("r10") = 56LL;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)151) /* SYS_FILE_QUERY_ATTRIBUTES */, "D"((long long)p), "S"(len),
                       "d"((long long)fni), "r"(cap_reg)
                     : "memory");
    return status;
}

static int msvcrt_fill_stat64(const char* path, struct msvcrt_stat64* st)
{
    if (!path || !st)
        return -1;
    char norm[256];
    int rel = 0;
    long long n = msvcrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
        return -1;
    unsigned char fni[56];
    long long status = msvcrt_query_attrs_syscall(norm, n, fni);
    if (status != 0 && rel && n + 8 < 264)
    {
        char dp[272];
        const char* d0 = "/disk/0/";
        int k = 0;
        for (; d0[k]; ++k)
            dp[k] = d0[k];
        for (int j = 0; j <= n; ++j)
            dp[k + j] = norm[j];
        status = msvcrt_query_attrs_syscall(dp, n + 8, fni);
    }
    if (status != 0)
        return -1;
    unsigned long long eof_sz = 0;
    unsigned int attrs = 0;
    __builtin_memcpy(&eof_sz, fni + 40, sizeof(eof_sz));
    __builtin_memcpy(&attrs, fni + 48, sizeof(attrs));
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = (attrs & 0x10u) ? (unsigned short)0x41EDu : (unsigned short)0x81A4u;
    st->st_nlink = 1;
    st->st_size = (long long)eof_sz;
    st->st_atime = 1704067200LL;
    st->st_mtime = 1704067200LL;
    st->st_ctime = 1704067200LL;
    return 0;
}

__declspec(dllexport) int _stat64(const char* path, struct msvcrt_stat64* st)
{
    return msvcrt_fill_stat64(path, st);
}

__declspec(dllexport) int _stat64i32(const char* path, struct msvcrt_stat64i32* st)
{
    if (!st)
        return -1;
    struct msvcrt_stat64 full;
    if (msvcrt_fill_stat64(path, &full) != 0)
        return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = full.st_mode;
    st->st_nlink = full.st_nlink;
    st->st_size = (long)full.st_size;
    st->st_atime = full.st_atime;
    st->st_mtime = full.st_mtime;
    st->st_ctime = full.st_ctime;
    return 0;
}

__declspec(dllexport) int _fstat64(int fd, struct msvcrt_stat64* st)
{
    if (!st)
        return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_nlink = 1;
    if (fd >= 0 && fd <= 2)
    {
        st->st_mode = 0x21B6u;
        return 0;
    }
    long long sz = _filelengthi64(fd);
    if (sz < 0)
        return -1;
    st->st_mode = 0x81A4u;
    st->st_size = sz;
    st->st_atime = 1704067200LL;
    st->st_mtime = 1704067200LL;
    st->st_ctime = 1704067200LL;
    return 0;
}

__declspec(dllexport) int _fstat64i32(int fd, struct msvcrt_stat64i32* st)
{
    if (!st)
        return -1;
    struct msvcrt_stat64 full;
    if (_fstat64(fd, &full) != 0)
        return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = full.st_mode;
    st->st_nlink = full.st_nlink;
    st->st_size = (long)full.st_size;
    st->st_atime = full.st_atime;
    st->st_mtime = full.st_mtime;
    st->st_ctime = full.st_ctime;
    return 0;
}

static long long msvcrt_thread_create(void* start, void* arg, unsigned stack_size)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)(msvcrt_uintptr_t)start),
                       "S"((long long)(msvcrt_uintptr_t)arg), "d"((long long)(msvcrt_uintptr_t)stack_size)
                     : "memory");
    return rv;
}

__declspec(dllexport) msvcrt_uintptr_t _beginthread(void (*start)(void*), unsigned stack_size, void* arg)
{
    if (!start)
        return (msvcrt_uintptr_t)-1L;
    long long h = msvcrt_thread_create((void*)start, arg, stack_size);
    return h < 0 ? (msvcrt_uintptr_t)-1L : (msvcrt_uintptr_t)h;
}

__declspec(dllexport) msvcrt_uintptr_t _beginthreadex(void* security, unsigned stack_size, unsigned (*start)(void*),
                                                      void* arg, unsigned initflag, unsigned* thrdaddr)
{
    (void)security;
    (void)initflag;
    if (!start)
        return 0;
    long long h = msvcrt_thread_create((void*)start, arg, stack_size);
    if (h < 0)
    {
        if (thrdaddr)
            *thrdaddr = 0;
        return 0;
    }
    if (thrdaddr)
        *thrdaddr = (unsigned)((msvcrt_uintptr_t)h & 0xFFFFFFFFu);
    return (msvcrt_uintptr_t)h;
}

__declspec(dllexport) __attribute__((noreturn)) void _endthread(void)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)0) : "memory");
    __builtin_unreachable();
}

__declspec(dllexport) __attribute__((noreturn)) void _endthreadex(unsigned retval)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)retval) : "memory");
    __builtin_unreachable();
}

__declspec(dllexport) char* _strdup(const char* s)
{
    if (!s)
        return 0;
    size_t n = strlen(s);
    long long p;
    __asm__ volatile("int $0x80"
                     : "=a"(p)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)(n + 1))
                     : "memory");
    if (!p)
        return 0;
    char* out = (char*)p;
    for (size_t i = 0; i <= n; ++i)
        out[i] = s[i];
    return out;
}

__declspec(dllexport) size_t strnlen(const char* s, size_t maxlen)
{
    if (!s)
        return 0;
    size_t n = 0;
    while (n < maxlen && s[n])
        ++n;
    return n;
}

__declspec(dllexport) size_t wcsnlen(const wchar_t16* s, size_t maxlen)
{
    if (!s)
        return 0;
    size_t n = 0;
    while (n < maxlen && s[n])
        ++n;
    return n;
}

__declspec(dllexport) char* strerror(int errnum)
{
    (void)errnum;
    static char msg[] = "I/O error";
    return msg;
}

__declspec(dllexport) void perror(const char* s)
{
    if (s && s[0])
    {
        msvcrt_sys_write(1, s, (long long)strlen(s));
        msvcrt_sys_write(1, ": ", 2);
    }
    msvcrt_sys_write(1, "I/O error\n", 10);
}

__declspec(dllexport) int strcpy_s(char* dst, size_t cap, const char* src)
{
    if (!dst || cap == 0 || !src)
    {
        if (dst && cap > 0)
            dst[0] = 0;
        return 22;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = 0;
    return src[i] == 0 ? 0 : 34;
}

__declspec(dllexport) int strcoll(const char* a, const char* b)
{
    return strcmp(a, b);
}

__declspec(dllexport) int _strncoll(const char* a, const char* b, size_t n)
{
    return strncmp(a, b, n);
}

__declspec(dllexport) int _stricoll(const char* a, const char* b)
{
    return _stricmp(a, b);
}

__declspec(dllexport) int _strnicoll(const char* a, const char* b, size_t n)
{
    return _strnicmp(a, b, n);
}

__declspec(dllexport) int wcscoll(const wchar_t16* a, const wchar_t16* b)
{
    return wcscmp(a, b);
}

__declspec(dllexport) int _wcsncoll(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    return wcsncmp(a, b, n);
}

static int msvcrt_wlower(wchar_t16 c)
{
    return (c >= 'A' && c <= 'Z') ? (int)(c - 'A' + 'a') : (int)c;
}

__declspec(dllexport) int _wcsicoll(const wchar_t16* a, const wchar_t16* b)
{
    while (*a && *b)
    {
        int ca = msvcrt_wlower(*a++);
        int cb = msvcrt_wlower(*b++);
        if (ca != cb)
            return ca - cb;
    }
    return msvcrt_wlower(*a) - msvcrt_wlower(*b);
}

__declspec(dllexport) int _wcsnicoll(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        int ca = msvcrt_wlower(a[i]);
        int cb = msvcrt_wlower(b[i]);
        if (ca != cb || a[i] == 0)
            return ca - cb;
    }
    return 0;
}

/* Locale model: the only locale with data in this CRT is "C" (ASCII
 * ctype, "." decimal point, no grouping). setlocale accepts "C", "POSIX"
 * and "" (the user-default locale, which is "C" here) for LC_ALL (0) and
 * each category LC_COLLATE..LC_TIME (1..5); any other name, or a
 * category outside 0..5, fails with NULL instead of pretending to
 * switch. A NULL locale queries the current name, which is always "C". */
static int msvcrt_locale_is_c(const char* s)
{
    if (s[0] == 0)
        return 1;
    if (s[0] == 'C' && s[1] == 0)
        return 1;
    return s[0] == 'P' && s[1] == 'O' && s[2] == 'S' && s[3] == 'I' && s[4] == 'X' && s[5] == 0;
}

__declspec(dllexport) char* setlocale(int category, const char* locale)
{
    static char c_locale[] = "C";
    if (category < 0 || category > 5)
        return (char*)0;
    if (!locale)
        return c_locale;
    return msvcrt_locale_is_c(locale) ? c_locale : (char*)0;
}

/* _wsetlocale - setlocale with a UTF-16 locale name (same model). */
__declspec(dllexport) wchar_t16* _wsetlocale(int category, const wchar_t16* locale)
{
    static wchar_t16 c_locale_w[2] = {'C', 0};
    if (category < 0 || category > 5)
        return (wchar_t16*)0;
    if (!locale)
        return c_locale_w;
    char narrow[8];
    unsigned i = 0;
    for (; i < 7u && locale[i] != 0; ++i)
        narrow[i] = (locale[i] < 0x80u) ? (char)locale[i] : '?';
    if (locale[i] != 0)
        return (wchar_t16*)0;
    narrow[i] = 0;
    return msvcrt_locale_is_c(narrow) ? c_locale_w : (wchar_t16*)0;
}

struct msvcrt_lconv
{
    char* decimal_point;
    char* thousands_sep;
    char* grouping;
    char* int_curr_symbol;
    char* currency_symbol;
    char* mon_decimal_point;
    char* mon_thousands_sep;
    char* mon_grouping;
    char* positive_sign;
    char* negative_sign;
    char int_frac_digits;
    char frac_digits;
    char p_cs_precedes;
    char p_sep_by_space;
    char n_cs_precedes;
    char n_sep_by_space;
    char p_sign_posn;
    char n_sign_posn;
};

__declspec(dllexport) struct msvcrt_lconv* localeconv(void)
{
    static char dot[] = ".";
    static char empty[] = "";
    static struct msvcrt_lconv c_lconv = {dot,   empty, empty, empty, empty, empty, empty, empty, empty,
                                          empty, 127,   127,   127,   127,   127,   127,   127,   127};
    return &c_lconv;
}

__declspec(dllexport) unsigned int ___lc_codepage_func(void)
{
    return 0;
}

__declspec(dllexport) long long _time64(long long* out)
{
    const unsigned long long ms = *(const volatile unsigned long long*)(msvcrt_uintptr_t)0x7FFE0320ULL;
    const long long t = 1704067200LL + (long long)(ms / 1000ULL);
    if (out)
        *out = t;
    return t;
}

__declspec(dllexport) long _time32(long* out)
{
    long long t = _time64(0);
    if (out)
        *out = (long)t;
    return (long)t;
}

struct msvcrt_tm
{
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};

__declspec(dllexport) struct msvcrt_tm* _localtime64(const long long* timer)
{
    static struct msvcrt_tm tm_val;
    long long t = timer ? *timer : 1704067200LL;
    long long sod = t >= 0 ? (t % 86400LL) : 0;
    tm_val.tm_sec = (int)(sod % 60LL);
    tm_val.tm_min = (int)((sod / 60LL) % 60LL);
    tm_val.tm_hour = (int)(sod / 3600LL);
    tm_val.tm_mday = 1;
    tm_val.tm_mon = 0;
    tm_val.tm_year = 124;
    tm_val.tm_wday = 1;
    tm_val.tm_yday = 0;
    tm_val.tm_isdst = 0;
    return &tm_val;
}

__declspec(dllexport) long long _mktime64(struct msvcrt_tm* tm)
{
    (void)tm;
    return 1704067200LL;
}

__declspec(dllexport) char* _ctime64(const long long* timer)
{
    (void)timer;
    static char buf[] = "Mon Jan  1 00:00:00 2024\n";
    return buf;
}

#include "../common/crt_strftime.h"

__declspec(dllexport) size_t strftime(char* str, size_t maxsize, const char* fmt, const struct msvcrt_tm* tm)
{
    if (!tm)
        return (size_t)duet_strftime_format(str, (unsigned long long)maxsize, fmt, 0, 0, 0, 1, 0, 124, 1, 0);
    return (size_t)duet_strftime_format(str, (unsigned long long)maxsize, fmt, tm->tm_sec, tm->tm_min, tm->tm_hour,
                                        tm->tm_mday, tm->tm_mon, tm->tm_year, tm->tm_wday, tm->tm_yday);
}

/* UTF-16 code units the UTF-8 text p[0..n) widens to. */
static int msvcrt_utf8_units(const char* p, int n)
{
    int units = 0;
    for (int i = 0; i < n; ++i)
    {
        const unsigned char b = (unsigned char)p[i];
        if ((b & 0xC0u) != 0x80u)
            units += (b >= 0xF0u) ? 2 : 1;
    }
    return units;
}

/* _vscwprintf - exact UTF-16 unit count of the formatted output, however
 * long (the full text is produced and counted, never estimated). */
__declspec(dllexport) int _vscwprintf(const wchar_t16* format, va_list arglist)
{
    if (!format)
        return -1;
    char nfmt_stack[512];
    MsvcrtText fmt = msvcrt_wfmt_full(format, nfmt_stack, sizeof(nfmt_stack));
    if (fmt.n < 0)
    {
        msvcrt_text_release(&fmt);
        return -1;
    }
    char nbuf[1024];
    MsvcrtText out = msvcrt_vfmt_full(nbuf, sizeof(nbuf), fmt.p, arglist, 1);
    msvcrt_text_release(&fmt);
    const int units = (out.n < 0) ? -1 : msvcrt_utf8_units(out.p, out.n);
    msvcrt_text_release(&out);
    return units;
}

__declspec(dllexport) int vswprintf_s(wchar_t16* buf, size_t cap, const wchar_t16* wfmt, va_list ap)
{
    return _vsnwprintf(buf, cap, wfmt, ap);
}

/* fwprintf / vfwprintf - the stream receives UTF-8 (this CRT's narrow
 * streams are byte streams); the result is the wide-character count. */
__declspec(dllexport) int vfwprintf(void* f, const wchar_t16* wfmt, va_list ap)
{
    if (!wfmt || !f)
        return -1;
    char nfmt_stack[512];
    MsvcrtText fmt = msvcrt_wfmt_full(wfmt, nfmt_stack, sizeof(nfmt_stack));
    if (fmt.n < 0)
    {
        msvcrt_text_release(&fmt);
        return -1;
    }
    char nbuf[1024];
    MsvcrtText out = msvcrt_vfmt_full(nbuf, sizeof(nbuf), fmt.p, ap, 1);
    msvcrt_text_release(&fmt);
    const int units = (out.n < 0) ? -1 : msvcrt_utf8_units(out.p, out.n);
    (void)msvcrt_emit_text(f, &out, sizeof(nbuf));
    return units;
}

__declspec(dllexport) int fwprintf(void* f, const wchar_t16* wfmt, ...)
{
    va_list ap;
    va_start(ap, wfmt);
    const int n = vfwprintf(f, wfmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) size_t mbrtowc(wchar_t16* pwc, const char* s, size_t n, void* ps)
{
    (void)ps;
    if (!s)
    {
        if (pwc)
            *pwc = 0;
        return 0;
    }
    if (n == 0)
        return (size_t)-2;
    unsigned char ch = (unsigned char)s[0];
    if (pwc)
        *pwc = (wchar_t16)ch;
    return ch == 0 ? 0 : 1;
}

__declspec(dllexport) size_t mbrlen(const char* s, size_t n, void* ps)
{
    wchar_t16 dummy = 0;
    return mbrtowc(&dummy, s, n, ps);
}

__declspec(dllexport) size_t mbsrtowcs(wchar_t16* dst, const char** src, size_t len, void* ps)
{
    (void)ps;
    if (!src || !*src)
        return 0;
    const char* s = *src;
    size_t i = 0;
    for (; s[i] && (!dst || i < len); ++i)
    {
        if (dst)
            dst[i] = (wchar_t16)(unsigned char)s[i];
    }
    if (dst && i < len)
    {
        dst[i] = 0;
        *src = 0;
    }
    else if (dst)
    {
        *src = s + i;
    }
    return i;
}

__declspec(dllexport) size_t wcrtomb(char* s, wchar_t16 wc, void* ps)
{
    (void)ps;
    if (!s)
        return 1;
    *s = (char)(wc & 0xFF);
    return 1;
}

static unsigned int g_msvcrt_rand_state = 1u;

__declspec(dllexport) void srand(unsigned int seed)
{
    g_msvcrt_rand_state = seed;
}

__declspec(dllexport) int rand(void)
{
    g_msvcrt_rand_state = g_msvcrt_rand_state * 214013u + 2531011u;
    return (int)((g_msvcrt_rand_state >> 16) & 0x7FFFu);
}

__declspec(dllexport) long _filelength(int fd)
{
    return (long)_filelengthi64(fd);
}

__declspec(dllexport) int _snprintf_s(char* buf, size_t size_of_buffer, size_t count, const char* fmt, ...)
{
    if (!buf || size_of_buffer == 0 || !fmt)
        return -1;
    size_t lim = size_of_buffer;
    if (count != (size_t)-1 && count + 1 < lim)
        lim = count + 1;
    va_list ap;
    va_start(ap, fmt);
    int n = msvcrt_vfmt(buf, lim, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= lim)
    {
        buf[lim - 1] = '\0';
        return (count == (size_t)-1) ? -1 : -1;
    }
    return n;
}

__declspec(dllexport) int strncpy_s(char* dst, size_t dstsz, const char* src, size_t count)
{
    if (!dst || dstsz == 0)
        return 22; /* EINVAL */
    if (!src)
    {
        dst[0] = '\0';
        return 22;
    }
    size_t lim = dstsz - 1;
    if (count != (size_t)-1 && count < lim)
        lim = count;
    size_t i = 0;
    while (i < lim && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return 0;
}

__declspec(dllexport) int strncat_s(char* dst, size_t dstsz, const char* src, size_t count)
{
    if (!dst || dstsz == 0)
        return 22;
    if (!src)
        return 22;
    size_t pos = 0;
    while (pos < dstsz && dst[pos] != '\0')
        ++pos;
    if (pos == dstsz)
        return 22;
    size_t avail = dstsz - 1 - pos;
    if (count != (size_t)-1 && count < avail)
        avail = count;
    size_t i = 0;
    while (i < avail && src[i] != '\0')
    {
        dst[pos + i] = src[i];
        ++i;
    }
    dst[pos + i] = '\0';
    return 0;
}

/* ------------------------------------------------------------------
 * C++ operator new / delete exports (used by D3DCOMPILER_46.dll et al.)
 * and freestanding math helpers (sqrt / sqrtf / pow / powf for d3dx9).
 * ------------------------------------------------------------------ */

int _fltused = 0x9875;

__attribute__((used)) void* msvcrt_op_new(size_t sz)
{
    size_t req = (sz == 0) ? 1 : sz;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)req) : "memory");
    return (void*)rv;
}

__attribute__((used)) void msvcrt_op_delete(void* p)
{
    if (!p)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
}

#ifndef DUETOS_MSVCRT_HOST_TEST
__asm__(".section .drectve,\"yn\"\n\t"
        ".ascii \" /EXPORT:??2@YAPEAX_K@Z=msvcrt_op_new\"\n\t"
        ".ascii \" /EXPORT:??_U@YAPEAX_K@Z=msvcrt_op_new\"\n\t"
        ".ascii \" /EXPORT:??3@YAXPEAX@Z=msvcrt_op_delete\"\n\t"
        ".ascii \" /EXPORT:??_V@YAXPEAX@Z=msvcrt_op_delete\"\n\t"
        ".text\n\t");
#endif

union msvcrt_f64_bits
{
    double d;
    unsigned long long u;
};

union msvcrt_f32_bits
{
    float f;
    unsigned int u;
};

__declspec(dllexport) double sqrt(double x)
{
    if (x < 0.0)
    {
        union msvcrt_f64_bits nan_b;
        nan_b.u = 0x7FF8000000000000ULL;
        return nan_b.d;
    }
    if (x == 0.0 || x != x)
        return x;
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
}

__declspec(dllexport) float sqrtf(float x)
{
    if (x < 0.0f)
    {
        union msvcrt_f32_bits nan_b;
        nan_b.u = 0x7FC00000u;
        return nan_b.f;
    }
    if (x == 0.0f || x != x)
        return x;
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x));
    return r;
}

static double msvcrt_log2_pos(double x)
{
    union msvcrt_f64_bits b;
    b.d = x;
    int e = (int)((b.u >> 52) & 0x7FFu) - 1023;
    if (e == -1023)
    {
        b.d = x * 4503599627370496.0;
        e = (int)((b.u >> 52) & 0x7FFu) - 1023 - 52;
    }
    b.u = (b.u & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    double m = b.d; /* [1.0, 2.0) */
    if (m > 1.4142135623730951)
    {
        m *= 0.5;
        e += 1;
    }
    /* ln(m) = 2 * (z + z^3/3 + z^5/5 + z^7/7 + z^9/9), z = (m-1)/(m+1) */
    double z = (m - 1.0) / (m + 1.0);
    double z2 = z * z;
    double p = z * (2.0 + z2 * (2.0 / 3.0 + z2 * (2.0 / 5.0 + z2 * (2.0 / 7.0 + z2 * (2.0 / 9.0)))));
    return (double)e + p * 1.44269504088896340736;
}

static double msvcrt_exp2_d(double x)
{
    if (x >= 1024.0)
    {
        union msvcrt_f64_bits inf_b;
        inf_b.u = 0x7FF0000000000000ULL;
        return inf_b.d;
    }
    if (x <= -1075.0)
        return 0.0;
    long long ki = (long long)(x >= 0.0 ? (x + 0.5) : (x - 0.5));
    double f = (x - (double)ki) * 0.69314718055994530942; /* f in [-ln2/2, ln2/2] */
    double ef =
        1.0 + f * (1.0 + f * (0.5 + f * (1.0 / 6.0 + f * (1.0 / 24.0 + f * (1.0 / 120.0 + f * (1.0 / 720.0))))));
    int exp_i = (int)ki;
    while (exp_i > 1023)
    {
        ef *= 8.98846567431158e+307;
        exp_i -= 1023;
    }
    while (exp_i < -1022)
    {
        ef *= 2.2250738585072014e-308;
        exp_i += 1022;
    }
    union msvcrt_f64_bits sc;
    sc.u = (unsigned long long)(exp_i + 1023) << 52;
    return ef * sc.d;
}

__declspec(dllexport) double pow(double x, double y)
{
    if (y == 0.0 || x == 1.0)
        return 1.0;
    if (x != x || y != y)
    {
        union msvcrt_f64_bits nan_b;
        nan_b.u = 0x7FF8000000000000ULL;
        return nan_b.d;
    }
    if (x == 0.0)
    {
        if (y > 0.0)
            return 0.0;
        union msvcrt_f64_bits inf_b;
        inf_b.u = 0x7FF0000000000000ULL;
        return inf_b.d;
    }
    int neg = 0;
    if (x < 0.0)
    {
        long long yi = (long long)y;
        if ((double)yi != y)
        {
            union msvcrt_f64_bits nan_b;
            nan_b.u = 0x7FF8000000000000ULL;
            return nan_b.d;
        }
        neg = (int)(yi & 1LL);
        x = -x;
    }
    double r = msvcrt_exp2_d(y * msvcrt_log2_pos(x));
    return neg ? -r : r;
}

__declspec(dllexport) float powf(float x, float y)
{
    return (float)pow((double)x, (double)y);
}

/* ------------------------------------------------------------------
 * Godot 4 / MinGW msvcrt.dll extensions: wide file open (_wfsopen,
 * _wfopen, _wfopen_s, freopen_s), CWD (_wchdir, _wgetcwd), stdio
 * limits & wide char I/O, DATA globals (__initenv, _commode, _fmode,
 * _timezone, _tzname), _fstat/_chsize, Win64 _setjmp/longjmp, format
 * & time helpers (_vscprintf, _vsnprintf_s, _itoa_s, _memicmp,
 * _gmtime64, wcsftime, strxfrm, wcsxfrm, iswctype, ceil).
 * ------------------------------------------------------------------ */

static void msvcrt_w_to_utf8(const wchar_t16* src, char* dst, size_t cap)
{
    if (!dst || cap == 0)
        return;
    size_t o = 0;
    if (src)
    {
        for (size_t i = 0; src[i] != 0 && o + 1 < cap; ++i)
        {
            unsigned int ch = (unsigned int)src[i];
            if (ch < 0x80u)
            {
                dst[o++] = (char)ch;
            }
            else if (ch < 0x800u && o + 2 < cap)
            {
                dst[o++] = (char)(0xC0u | (ch >> 6));
                dst[o++] = (char)(0x80u | (ch & 0x3Fu));
            }
            else if (o + 3 < cap)
            {
                dst[o++] = (char)(0xE0u | (ch >> 12));
                dst[o++] = (char)(0x80u | ((ch >> 6) & 0x3Fu));
                dst[o++] = (char)(0x80u | (ch & 0x3Fu));
            }
            else
            {
                break;
            }
        }
    }
    dst[o] = '\0';
}

__declspec(dllexport) DUETOS_FILE* _wfopen(const wchar_t16* wpath, const wchar_t16* wmode)
{
    if (!wpath)
        return (DUETOS_FILE*)0;
    /* The name _wopen would open: one byte per unit, never masked or cut. */
    char apath[256];
    char amode[32];
    if (Win32WidePathToNarrow(wpath, apath, (int)sizeof(apath)) < 0)
    {
        *_errno() = 2; /* ENOENT */
        return (DUETOS_FILE*)0;
    }
    msvcrt_w_to_utf8(wmode, amode, sizeof(amode));
    return fopen(apath, amode);
}

__declspec(dllexport) DUETOS_FILE* _wfsopen(const wchar_t16* filename, const wchar_t16* mode, int shflag)
{
    (void)shflag;
    return _wfopen(filename, mode);
}

__declspec(dllexport) int _wfopen_s(DUETOS_FILE** pFile, const wchar_t16* filename, const wchar_t16* mode)
{
    if (!pFile)
        return 22; /* EINVAL */
    *pFile = _wfopen(filename, mode);
    return *pFile ? 0 : 2; /* ENOENT */
}

__declspec(dllexport) int freopen_s(DUETOS_FILE** pFile, const char* path, const char* mode, DUETOS_FILE* stream)
{
    if (!pFile)
        return 22;
    if (stream && !iob_is_std(stream))
        fclose(stream);
    *pFile = fopen(path, mode);
    return *pFile ? 0 : 2;
}

static wchar_t16 g_msvcrt_cwd_w[512] = {'X', ':', '\\', 0};

__declspec(dllexport) int _wchdir(const wchar_t16* path)
{
    if (!path || !path[0])
        return -1;
    size_t i = 0;
    while (path[i] && i + 1 < 512)
    {
        g_msvcrt_cwd_w[i] = (path[i] == '/') ? (wchar_t16)'\\' : path[i];
        ++i;
    }
    g_msvcrt_cwd_w[i] = 0;
    return 0;
}

__declspec(dllexport) wchar_t16* _wgetcwd(wchar_t16* buf, int maxlen)
{
    size_t len = wcslen(g_msvcrt_cwd_w);
    if (!buf)
    {
        size_t alloc_chars = (maxlen > 0 && (size_t)maxlen > len + 1) ? (size_t)maxlen : (len + 1);
        buf = (wchar_t16*)msvcrt_op_new(alloc_chars * sizeof(wchar_t16));
        if (!buf)
            return (wchar_t16*)0;
        maxlen = (int)alloc_chars;
    }
    if (maxlen <= 0 || (size_t)maxlen <= len)
        return (wchar_t16*)0;
    for (size_t i = 0; i <= len; ++i)
        buf[i] = g_msvcrt_cwd_w[i];
    return buf;
}

static int g_msvcrt_maxstdio = 512;

__declspec(dllexport) int _setmaxstdio(int newmax)
{
    if (newmax < 20 || newmax > 8192)
        return -1;
    g_msvcrt_maxstdio = newmax;
    return g_msvcrt_maxstdio;
}

__declspec(dllexport) int _getmaxstdio(void)
{
    return g_msvcrt_maxstdio;
}

__declspec(dllexport) int _fstat(int fd, struct msvcrt_stat64i32* st)
{
    return _fstat64i32(fd, st);
}

__declspec(dllexport) int _chsize(int fd, long size)
{
    (void)size;
    return fd < 0 ? -1 : 0;
}

__declspec(dllexport) int putchar(int c)
{
    return fputc(c, &__iob_func()[1]);
}

__declspec(dllexport) int fputwc(wchar_t16 wc, void* f)
{
    return fputc((int)(wc & 0xFFu), f) < 0 ? 0xFFFF : (int)wc;
}

__declspec(dllexport) int putwc(wchar_t16 wc, void* f)
{
    return fputwc(wc, f);
}

__declspec(dllexport) int getwc(void* f)
{
    int c = fgetc(f);
    return c < 0 ? 0xFFFF : c;
}

__declspec(dllexport) int ungetwc(wchar_t16 wc, void* f)
{
    if (wc == 0xFFFFu)
        return 0xFFFF;
    return ungetc((int)(wc & 0xFFu), f) < 0 ? 0xFFFF : (int)wc;
}

/* DATA globals exported via /export:...,DATA */
static char* g_msvcrt_empty_env[1] = {(char*)0};
__declspec(dllexport) char** __initenv = g_msvcrt_empty_env;
__declspec(dllexport) int _commode = 0;
__declspec(dllexport) int _fmode = 0;
__declspec(dllexport) long _timezone = 0;
static char g_msvcrt_tz_utc[] = "UTC";
static char g_msvcrt_tz_empty[] = "";
__declspec(dllexport) char* _tzname[2] = {g_msvcrt_tz_utc, g_msvcrt_tz_empty};

static int g_msvcrt_errno = 0;

__declspec(dllexport) int* _errno(void)
{
    return &g_msvcrt_errno;
}

__declspec(dllexport) int ___mb_cur_max_func(void)
{
    return 1;
}

__declspec(dllexport) int _getpid(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) /* SYS_GETPID */ : "memory");
    return (int)rv;
}

__declspec(dllexport) void _amsg_exit(int rterrnum)
{
    /* SYS_PROCESS_TERMINATE on the current process: a runtime error ends
     * every thread, not only this one. */
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)145), "D"((long long)-1), "S"((long long)rterrnum)
                     : "memory");
    for (;;)
    {
    }
}

__declspec(dllexport) void _assert(const char* msg, const char* file, unsigned int line)
{
    (void)msg;
    (void)file;
    (void)line;
}

static MsvcrtLockTable g_msvcrt_lock_table;

static unsigned long long msvcrt_current_tid(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) /* SYS_GETPID */ : "memory");
    return (unsigned long long)rv;
}

static void msvcrt_yield_cpu(void)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)3) /* SYS_YIELD */ : "memory");
}

__declspec(dllexport) void _lock(int locknum)
{
    msvcrt_lock_acquire(&g_msvcrt_lock_table, locknum, msvcrt_current_tid(), msvcrt_yield_cpu);
}

__declspec(dllexport) void _unlock(int locknum)
{
    msvcrt_lock_release(&g_msvcrt_lock_table, locknum, msvcrt_current_tid());
}

/* ------------------------------------------------------------------
 * Real MSVC x64 std::exception (24-byte layout + 2-slot vtable)
 * ------------------------------------------------------------------ */

static void* msvcrt_exception_scalar_dtor(MsvcrtException* self, unsigned int flags);
__attribute__((used)) const char* msvcrt_exception_what(const MsvcrtException* self);

static const void* const g_msvcrt_exception_vtable[2] = {
    (const void*)msvcrt_exception_scalar_dtor,
    (const void*)msvcrt_exception_what,
};

static void* msvcrt_exception_scalar_dtor(MsvcrtException* self, unsigned int flags)
{
    if (self)
        self->vptr = g_msvcrt_exception_vtable;
    return msvcrt_exc_scalar_dtor(self, flags, msvcrt_op_delete);
}

__attribute__((used)) MsvcrtException* msvcrt_exception_ctor_default(MsvcrtException* self)
{
    return msvcrt_exc_ctor_default(self, g_msvcrt_exception_vtable);
}

__attribute__((used)) MsvcrtException* msvcrt_exception_ctor_copy(MsvcrtException* self, const MsvcrtException* other)
{
    return msvcrt_exc_ctor_copy(self, g_msvcrt_exception_vtable, other, msvcrt_op_new);
}

__attribute__((used)) MsvcrtException* msvcrt_exception_ctor_cstr(MsvcrtException* self, const char* const* msg)
{
    return msvcrt_exc_ctor_cstr(self, g_msvcrt_exception_vtable, msg, msvcrt_op_new);
}

__attribute__((used)) MsvcrtException* msvcrt_exception_ctor_cstr_nocopy(MsvcrtException* self, const char* const* msg,
                                                                         int nocopy_tag)
{
    return msvcrt_exc_ctor_cstr_nocopy(self, g_msvcrt_exception_vtable, msg, nocopy_tag);
}

__attribute__((used)) MsvcrtException* msvcrt_exception_copy_assign(MsvcrtException* self, const MsvcrtException* other)
{
    return msvcrt_exc_copy_assign(self, other, msvcrt_op_new, msvcrt_op_delete);
}

__attribute__((used)) void msvcrt_exception_dtor(MsvcrtException* self)
{
    if (self)
        self->vptr = g_msvcrt_exception_vtable;
    msvcrt_exc_dtor(self, msvcrt_op_delete);
}

__attribute__((used)) const char* msvcrt_exception_what(const MsvcrtException* self)
{
    return msvcrt_exc_what(self);
}

__declspec(dllexport) int _set_error_mode(int mode)
{
    static int g_err_mode = 0;
    if (mode != 3 /* _REPORT_ERRMODE */)
        g_err_mode = mode;
    return g_err_mode;
}

__declspec(dllexport) int _vscprintf(const char* fmt, va_list ap)
{
    if (!fmt)
        return -1;
    return msvcrt_vfmt((char*)0, 0, fmt, ap);
}

__declspec(dllexport) int _vsnprintf_s(char* buf, size_t size_of_buffer, size_t count, const char* fmt, va_list ap)
{
    if (!buf || size_of_buffer == 0 || !fmt)
        return -1;
    size_t lim = size_of_buffer;
    if (count != (size_t)-1 && count + 1 < lim)
        lim = count + 1;
    int n = msvcrt_vfmt(buf, lim, fmt, ap);
    if (n < 0 || (size_t)n >= lim)
    {
        buf[lim - 1] = '\0';
        return -1;
    }
    return n;
}

__declspec(dllexport) int _itoa_s(int val, char* buf, size_t bufsz, int radix)
{
    if (!buf || bufsz == 0 || radix < 2 || radix > 36)
        return 22; /* EINVAL */
    char tmp[40];
    size_t n = 0;
    int neg = 0;
    unsigned int u;
    if (radix == 10 && val < 0)
    {
        neg = 1;
        u = (unsigned int)(-(long long)val);
    }
    else
    {
        u = (unsigned int)val;
    }
    do
    {
        unsigned int d = u % (unsigned int)radix;
        tmp[n++] = (d < 10u) ? (char)('0' + d) : (char)('a' + (d - 10u));
        u /= (unsigned int)radix;
    } while (u != 0u && n < sizeof(tmp));
    if (neg)
        tmp[n++] = '-';
    if (n + 1 > bufsz)
    {
        buf[0] = '\0';
        return 34; /* ERANGE */
    }
    for (size_t i = 0; i < n; ++i)
        buf[i] = tmp[n - 1 - i];
    buf[n] = '\0';
    return 0;
}

__declspec(dllexport) int _memicmp(const void* a, const void* b, size_t n)
{
    const unsigned char* pa = (const unsigned char*)a;
    const unsigned char* pb = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i)
    {
        int ca = (pa[i] >= 'A' && pa[i] <= 'Z') ? (int)(pa[i] + 32) : (int)pa[i];
        int cb = (pb[i] >= 'A' && pb[i] <= 'Z') ? (int)(pb[i] + 32) : (int)pb[i];
        if (ca != cb)
            return ca - cb;
    }
    return 0;
}

__declspec(dllexport) struct msvcrt_tm* _gmtime64(const long long* timer)
{
    static struct msvcrt_tm g_tm;
    long long t = timer ? *timer : 0LL;
    if (t < 0)
        t = 0;
    long long days = t / 86400LL;
    long long rem = t % 86400LL;
    g_tm.tm_hour = (int)(rem / 3600LL);
    g_tm.tm_min = (int)((rem % 3600LL) / 60LL);
    g_tm.tm_sec = (int)(rem % 60LL);
    g_tm.tm_wday = (int)((days + 4LL) % 7LL);
    long long z = days + 719468LL;
    long long era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    long long doe = z - era * 146097LL;
    long long yoe = (doe - doe / 1460LL + doe / 36524LL - doe / 146096LL) / 365LL;
    long long y = yoe + era * 400LL;
    long long doy = doe - (365LL * yoe + yoe / 4LL - yoe / 100LL);
    long long mp = (5LL * doy + 2LL) / 153LL;
    long long d = doy - (153LL * mp + 2LL) / 5LL + 1LL;
    long long m = mp + (mp < 10LL ? 3LL : -9LL);
    y += (m <= 2LL);
    g_tm.tm_year = (int)(y - 1900LL);
    g_tm.tm_mon = (int)(m - 1LL);
    g_tm.tm_mday = (int)d;
    g_tm.tm_yday = (int)((doy + 59LL) % 365LL);
    g_tm.tm_isdst = 0;
    return &g_tm;
}

__declspec(dllexport) int iswctype(wchar_t16 c, unsigned short desc)
{
    unsigned short mask = 0;
    if (c >= 'A' && c <= 'Z')
        mask |= 0x0001u | 0x0100u; /* UPPER | ALPHA */
    if (c >= 'a' && c <= 'z')
        mask |= 0x0002u | 0x0100u; /* LOWER | ALPHA */
    if (c >= '0' && c <= '9')
        mask |= 0x0004u | 0x0080u; /* DIGIT | XDIGIT */
    if ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))
        mask |= 0x0080u; /* XDIGIT */
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f')
        mask |= 0x0008u; /* SPACE */
    if (c == ' ' || c == '\t')
        mask |= 0x0040u; /* BLANK */
    if (c < 0x20u || c == 0x7Fu)
        mask |= 0x0020u; /* CNTRL */
    if ((c >= 0x21u && c <= 0x2Fu) || (c >= 0x3Au && c <= 0x40u) || (c >= 0x5Bu && c <= 0x60u) ||
        (c >= 0x7Bu && c <= 0x7Eu))
        mask |= 0x0010u; /* PUNCT */
    return (mask & desc) ? 1 : 0;
}

__declspec(dllexport) size_t strxfrm(char* dst, const char* src, size_t n)
{
    if (!src)
        return 0;
    size_t len = strlen(src);
    if (dst && n > 0)
    {
        size_t cp = len < n ? len : (n - 1);
        for (size_t i = 0; i < cp; ++i)
            dst[i] = src[i];
        dst[cp] = '\0';
    }
    return len;
}

__declspec(dllexport) size_t wcsxfrm(wchar_t16* dst, const wchar_t16* src, size_t n)
{
    if (!src)
        return 0;
    size_t len = wcslen(src);
    if (dst && n > 0)
    {
        size_t cp = len < n ? len : (n - 1);
        for (size_t i = 0; i < cp; ++i)
            dst[i] = src[i];
        dst[cp] = 0;
    }
    return len;
}

__declspec(dllexport) size_t wcsftime(wchar_t16* dst, size_t maxsize, const wchar_t16* wfmt, const struct msvcrt_tm* tm)
{
    if (!dst || maxsize == 0 || !wfmt)
        return 0;
    char afmt[256];
    char out[256];
    msvcrt_w_to_utf8(wfmt, afmt, sizeof(afmt));
    size_t n = strftime(out, sizeof(out), afmt, tm);
    if (n == 0 || n >= maxsize)
        return 0;
    for (size_t i = 0; i <= n; ++i)
        dst[i] = (wchar_t16)(unsigned char)out[i];
    return n;
}

__declspec(dllexport) double ceil(double x)
{
    union msvcrt_f64_bits b;
    b.d = x;
    int exp = (int)((b.u >> 52) & 0x7FFu) - 1023;
    if (exp >= 52)
        return x;
    if (exp < 0)
    {
        if (x > 0.0)
            return 1.0;
        if (x == 0.0)
            return x;
        return -0.0;
    }
    unsigned long long frac_mask = (1ULL << (52 - exp)) - 1ULL;
    if ((b.u & frac_mask) == 0ULL)
        return x;
    int neg = (int)(b.u >> 63);
    b.u &= ~frac_mask;
    return neg ? b.d : (b.d + 1.0);
}

/* Win64 _setjmp / longjmp saving/restoring Windows _JUMP_BUFFER (256 bytes). */
__attribute__((naked, used)) int msvcrt_setjmp_impl(void* buf, void* frame)
{
    __asm__("movq %rdx, 0x00(%rcx)\n\t"
            "movq %rbx, 0x08(%rcx)\n\t"
            "leaq 8(%rsp), %rax\n\t"
            "movq %rax, 0x10(%rcx)\n\t"
            "movq %rbp, 0x18(%rcx)\n\t"
            "movq %rsi, 0x20(%rcx)\n\t"
            "movq %rdi, 0x28(%rcx)\n\t"
            "movq %r12, 0x30(%rcx)\n\t"
            "movq %r13, 0x38(%rcx)\n\t"
            "movq %r14, 0x40(%rcx)\n\t"
            "movq %r15, 0x48(%rcx)\n\t"
            "movq (%rsp), %rax\n\t"
            "movq %rax, 0x50(%rcx)\n\t"
            "stmxcsr 0x58(%rcx)\n\t"
            "fnstcw 0x5C(%rcx)\n\t"
            "movups %xmm6, 0x60(%rcx)\n\t"
            "movups %xmm7, 0x70(%rcx)\n\t"
            "movups %xmm8, 0x80(%rcx)\n\t"
            "movups %xmm9, 0x90(%rcx)\n\t"
            "movups %xmm10, 0xA0(%rcx)\n\t"
            "movups %xmm11, 0xB0(%rcx)\n\t"
            "movups %xmm12, 0xC0(%rcx)\n\t"
            "movups %xmm13, 0xD0(%rcx)\n\t"
            "movups %xmm14, 0xE0(%rcx)\n\t"
            "movups %xmm15, 0xF0(%rcx)\n\t"
            "xorl %eax, %eax\n\t"
            "ret\n\t");
}

__attribute__((naked, used)) void msvcrt_longjmp_impl(void* buf, int val)
{
    __asm__("movl %edx, %eax\n\t"
            "testl %eax, %eax\n\t"
            "jnz 1f\n\t"
            "movl $1, %eax\n\t"
            "1:\n\t"
            "movq 0x08(%rcx), %rbx\n\t"
            "movq 0x18(%rcx), %rbp\n\t"
            "movq 0x20(%rcx), %rsi\n\t"
            "movq 0x28(%rcx), %rdi\n\t"
            "movq 0x30(%rcx), %r12\n\t"
            "movq 0x38(%rcx), %r13\n\t"
            "movq 0x40(%rcx), %r14\n\t"
            "movq 0x48(%rcx), %r15\n\t"
            "ldmxcsr 0x58(%rcx)\n\t"
            "fldcw 0x5C(%rcx)\n\t"
            "movups 0x60(%rcx), %xmm6\n\t"
            "movups 0x70(%rcx), %xmm7\n\t"
            "movups 0x80(%rcx), %xmm8\n\t"
            "movups 0x90(%rcx), %xmm9\n\t"
            "movups 0xA0(%rcx), %xmm10\n\t"
            "movups 0xB0(%rcx), %xmm11\n\t"
            "movups 0xC0(%rcx), %xmm12\n\t"
            "movups 0xD0(%rcx), %xmm13\n\t"
            "movups 0xE0(%rcx), %xmm14\n\t"
            "movups 0xF0(%rcx), %xmm15\n\t"
            "movq 0x50(%rcx), %rdx\n\t"
            "movq 0x10(%rcx), %rsp\n\t"
            "jmpq *%rdx\n\t");
}
