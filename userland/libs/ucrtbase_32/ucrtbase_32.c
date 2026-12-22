/*
 * userland/libs/ucrtbase_32/ucrtbase_32.c
 *
 * Freestanding DuetOS ucrtbase.dll (i386 / PE32 companion) — backs
 * modern MSVC Universal CRT (`api-ms-win-crt-*`) imports for 32-bit
 * PE32 applications (e.g. SysWOW64/curl.exe, VS 2015-2022 32-bit apps).
 *
 * Reads real command line & program name from kProcEnvVa (0x65000000),
 * wires heap to SYS_HEAPEX_*, stdio/fd I/O to SYS_WRITE/SYS_FILE_*,
 * and exports full IEEE-754 transcendental math from duet_math_ieee754.h.
 */

#include <stdarg.h>

#ifndef DUETOS_UCRTBASE32_HOST_TEST
#include "../common/duet32_syscall.h"
#endif
#include "../common/duet_checked_mul.h"
#include "../common/duet_math_ieee754.h"
#include "../kernel32_32/kernel32_32_paths.h"

#ifdef DUETOS_UCRTBASE32_HOST_TEST
typedef unsigned long long ucrt32_uarg_t;
#else
typedef unsigned int ucrt32_uarg_t;
#endif

int _fltused = 0;

typedef unsigned int size_t;
typedef unsigned short wchar_t16;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef long long __time64_t;

#define DUET32_HEAP_VA 0x50000000u
#define DUET32_PROCENV_VA 0x65000000u

/* ------------------------------------------------------------------
 * Soft 64-bit unsigned divmod by small base (avoids _aulldiv/_aullrem)
 * ------------------------------------------------------------------ */

static unsigned u64_divmod_small(unsigned long long* val, unsigned base)
{
    unsigned long long q = 0;
    unsigned long long rem = 0;
    unsigned long long v = *val;
    for (int bit = 63; bit >= 0; --bit)
    {
        rem = (rem << 1) | ((v >> bit) & 1ULL);
        if (rem >= (unsigned long long)base)
        {
            rem -= (unsigned long long)base;
            q |= (1ULL << bit);
        }
    }
    *val = q;
    return (unsigned)rem;
}

/* ------------------------------------------------------------------
 * Memory & String primitives
 * ------------------------------------------------------------------ */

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
    {
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
    }
    else
    {
        for (size_t i = n; i > 0; --i)
            d[i - 1] = s[i - 1];
    }
    return dst;
}

__declspec(dllexport) void* memset(void* dst, int v, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = (unsigned char)v;
    return dst;
}

__declspec(dllexport) int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i)
    {
        if (x[i] != y[i])
            return (int)x[i] - (int)y[i];
    }
    return 0;
}

__declspec(dllexport) void* memchr(const void* ptr, int v, size_t n)
{
    const unsigned char* p = (const unsigned char*)ptr;
    unsigned char t = (unsigned char)v;
    for (size_t i = 0; i < n; ++i)
    {
        if (p[i] == t)
            return (void*)(p + i);
    }
    return (void*)0;
}

__declspec(dllexport) size_t strlen(const char* s)
{
    size_t n = 0;
    while (s && s[n])
        ++n;
    return n;
}

__declspec(dllexport) size_t strnlen(const char* s, size_t maxn)
{
    size_t n = 0;
    while (s && n < maxn && s[n])
        ++n;
    return n;
}

__declspec(dllexport) int strcmp(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) int strncmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == '\0')
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    return 0;
}

static char u32_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

__declspec(dllexport) int _stricmp(const char* a, const char* b)
{
    for (;; ++a, ++b)
    {
        char x = u32_lower(*a), y = u32_lower(*b);
        if (x != y || x == '\0')
            return (int)(unsigned char)x - (int)(unsigned char)y;
    }
}

__declspec(dllexport) int _strnicmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        char x = u32_lower(a[i]), y = u32_lower(b[i]);
        if (x != y || x == '\0')
            return (int)(unsigned char)x - (int)(unsigned char)y;
    }
    return 0;
}

__declspec(dllexport) char* strcpy(char* dst, const char* src)
{
    char* p = dst;
    while ((*p++ = *src++) != '\0')
        ;
    return dst;
}

__declspec(dllexport) char* strncpy(char* dst, const char* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = '\0';
    return dst;
}

__declspec(dllexport) char* strcat(char* dst, const char* src)
{
    char* p = dst;
    while (*p)
        ++p;
    while ((*p++ = *src++) != '\0')
        ;
    return dst;
}

__declspec(dllexport) char* strncat(char* dst, const char* src, size_t n)
{
    char* p = dst;
    while (*p)
        ++p;
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        p[i] = src[i];
    p[i] = '\0';
    return dst;
}

__declspec(dllexport) char* strchr(const char* s, int c)
{
    char t = (char)c;
    while (*s)
    {
        if (*s == t)
            return (char*)s;
        ++s;
    }
    return t == '\0' ? (char*)s : (char*)0;
}

__declspec(dllexport) char* strrchr(const char* s, int c)
{
    char t = (char)c;
    const char* last = (const char*)0;
    while (*s)
    {
        if (*s == t)
            last = s;
        ++s;
    }
    return t == '\0' ? (char*)s : (char*)last;
}

__declspec(dllexport) char* strstr(const char* hay, const char* needle)
{
    if (!*needle)
        return (char*)hay;
    for (; *hay; ++hay)
    {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n)
        {
            ++h;
            ++n;
        }
        if (!*n)
            return (char*)hay;
    }
    return (char*)0;
}

__declspec(dllexport) size_t strspn(const char* s, const char* accept)
{
    size_t n = 0;
    while (s[n] && strchr(accept, (unsigned char)s[n]) != (char*)0)
        ++n;
    return n;
}

__declspec(dllexport) size_t strcspn(const char* s, const char* reject)
{
    size_t n = 0;
    while (s[n] && strchr(reject, (unsigned char)s[n]) == (char*)0)
        ++n;
    return n;
}

__declspec(dllexport) char* strpbrk(const char* s, const char* accept)
{
    while (*s)
    {
        if (strchr(accept, (unsigned char)*s))
            return (char*)s;
        ++s;
    }
    return (char*)0;
}

__declspec(dllexport) char* strtok_s(char* str, const char* delim, char** ctx)
{
    char* p = str ? str : (ctx ? *ctx : (char*)0);
    if (!p)
        return (char*)0;
    p += strspn(p, delim);
    if (*p == '\0')
    {
        if (ctx)
            *ctx = (char*)0;
        return (char*)0;
    }
    char* tok = p;
    p += strcspn(p, delim);
    if (*p != '\0')
    {
        *p = '\0';
        ++p;
    }
    if (ctx)
        *ctx = p;
    return tok;
}

static char* g_strtok_state = (char*)0;

__declspec(dllexport) char* strtok(char* str, const char* delim)
{
    return strtok_s(str, delim, &g_strtok_state);
}

__declspec(dllexport) size_t wcslen(const wchar_t16* s)
{
    size_t n = 0;
    while (s && s[n])
        ++n;
    return n;
}

__declspec(dllexport) size_t wcsnlen(const wchar_t16* s, size_t maxn)
{
    size_t n = 0;
    while (s && n < maxn && s[n])
        ++n;
    return n;
}

__declspec(dllexport) int wcscmp(const wchar_t16* a, const wchar_t16* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) int wcsncmp(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == 0)
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

static wchar_t16 u32_wlower(wchar_t16 c)
{
    return (c >= 'A' && c <= 'Z') ? (wchar_t16)(c - 'A' + 'a') : c;
}

__declspec(dllexport) int _wcsicmp(const wchar_t16* a, const wchar_t16* b)
{
    for (;; ++a, ++b)
    {
        wchar_t16 x = u32_wlower(*a), y = u32_wlower(*b);
        if (x != y || x == 0)
            return (int)x - (int)y;
    }
}

__declspec(dllexport) int _wcsnicmp(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        wchar_t16 x = u32_wlower(a[i]), y = u32_wlower(b[i]);
        if (x != y || x == 0)
            return (int)x - (int)y;
    }
    return 0;
}

__declspec(dllexport) wchar_t16* wcscpy(wchar_t16* dst, const wchar_t16* src)
{
    wchar_t16* p = dst;
    while ((*p++ = *src++) != 0)
        ;
    return dst;
}

__declspec(dllexport) int wcscpy_s(wchar_t16* dst, size_t dst_count, const wchar_t16* src)
{
    if (!dst || !src || dst_count == 0)
        return 22;
    size_t i = 0;
    for (; i + 1 < dst_count && src[i] != 0; ++i)
        dst[i] = src[i];
    dst[i] = 0;
    return src[i] == 0 ? 0 : 34;
}

__declspec(dllexport) wchar_t16* wcsncpy(wchar_t16* dst, const wchar_t16* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = 0;
    return dst;
}

__declspec(dllexport) wchar_t16* wcscat(wchar_t16* dst, const wchar_t16* src)
{
    wchar_t16* p = dst;
    while (*p)
        ++p;
    while ((*p++ = *src++) != 0)
        ;
    return dst;
}

__declspec(dllexport) wchar_t16* wcschr(const wchar_t16* s, wchar_t16 c)
{
    while (*s)
    {
        if (*s == c)
            return (wchar_t16*)s;
        ++s;
    }
    return c == 0 ? (wchar_t16*)s : (wchar_t16*)0;
}

__declspec(dllexport) wchar_t16* wcsrchr(const wchar_t16* s, wchar_t16 c)
{
    const wchar_t16* last = (const wchar_t16*)0;
    while (*s)
    {
        if (*s == c)
            last = s;
        ++s;
    }
    return c == 0 ? (wchar_t16*)s : (wchar_t16*)last;
}

__declspec(dllexport) wchar_t16* wcsstr(const wchar_t16* hay, const wchar_t16* needle)
{
    if (!*needle)
        return (wchar_t16*)hay;
    for (; *hay; ++hay)
    {
        const wchar_t16* h = hay;
        const wchar_t16* n = needle;
        while (*h && *n && *h == *n)
        {
            ++h;
            ++n;
        }
        if (!*n)
            return (wchar_t16*)hay;
    }
    return (wchar_t16*)0;
}

/* ------------------------------------------------------------------
 * Heap
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* malloc(size_t sz)
{
    if (sz == 0)
        sz = 1;
    return (void*)(ULONG)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, DUET32_HEAP_VA, sz);
}

__declspec(dllexport) void* calloc(size_t n, size_t sz)
{
    /* A product that wraps 32 bits must fail, not return a
     * short block the caller then writes past. */
    size_t total = 0;
    if (!duet_mul_size32_checked(n, sz, &total))
        return (void*)0;
    if (total == 0)
        total = 1;
    void* p = malloc(total);
    if (p)
        memset(p, 0, total);
    return p;
}

__declspec(dllexport) void* realloc(void* ptr, size_t sz)
{
    return (void*)(ULONG)duet_syscall3(197 /* SYS_HEAPEX_REALLOC */, DUET32_HEAP_VA, (ULONG)ptr, sz);
}

__declspec(dllexport) void free(void* ptr)
{
    if (ptr)
        duet_syscall2(195 /* SYS_HEAPEX_FREE */, DUET32_HEAP_VA, (ULONG)ptr);
}

__declspec(dllexport) size_t _msize(void* ptr)
{
    if (!ptr)
        return 0;
    return (size_t)duet_syscall2(196 /* SYS_HEAPEX_SIZE */, DUET32_HEAP_VA, (ULONG)ptr);
}

__declspec(dllexport) void* _aligned_malloc(size_t sz, size_t align)
{
    (void)align;
    return malloc(sz);
}

__declspec(dllexport) void _aligned_free(void* ptr)
{
    free(ptr);
}

__declspec(dllexport) char* _strdup(const char* s)
{
    if (!s)
        return (char*)0;
    size_t n = strlen(s) + 1u;
    char* p = (char*)malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

__declspec(dllexport) char* strdup(const char* s)
{
    return _strdup(s);
}

/* ------------------------------------------------------------------
 * Ctype, numeric conversions, sorting
 * ------------------------------------------------------------------ */

__declspec(dllexport) int isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}
__declspec(dllexport) int isdigit(int c)
{
    return c >= '0' && c <= '9';
}
__declspec(dllexport) int isxdigit(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
__declspec(dllexport) int isupper(int c)
{
    return c >= 'A' && c <= 'Z';
}
__declspec(dllexport) int islower(int c)
{
    return c >= 'a' && c <= 'z';
}
__declspec(dllexport) int isalpha(int c)
{
    return isupper(c) || islower(c);
}
__declspec(dllexport) int isalnum(int c)
{
    return isalpha(c) || isdigit(c);
}
__declspec(dllexport) int isprint(int c)
{
    return c >= 0x20 && c <= 0x7E;
}
__declspec(dllexport) int iscntrl(int c)
{
    return (c >= 0 && c < 0x20) || c == 0x7F;
}
__declspec(dllexport) int isgraph(int c)
{
    return c > 0x20 && c <= 0x7E;
}
__declspec(dllexport) int ispunct(int c)
{
    return isgraph(c) && !isalnum(c);
}
__declspec(dllexport) int tolower(int c)
{
    return isupper(c) ? (c - 'A' + 'a') : c;
}
__declspec(dllexport) int toupper(int c)
{
    return islower(c) ? (c - 'a' + 'A') : c;
}
__declspec(dllexport) int iswspace(int c)
{
    return isspace(c);
}
__declspec(dllexport) int iswdigit(int c)
{
    return isdigit(c);
}
__declspec(dllexport) int iswalpha(int c)
{
    return isalpha(c);
}
__declspec(dllexport) int towlower(int c)
{
    return tolower(c);
}
__declspec(dllexport) int towupper(int c)
{
    return toupper(c);
}

__declspec(dllexport) unsigned long long strtoull(const char* s, char** endp, int base)
{
    const char* p = s;
    while (isspace((unsigned char)*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            base = 16;
            p += 2;
        }
        else if (p[0] == '0')
            base = 8;
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    unsigned long long acc = 0;
    while (*p)
    {
        int d = -1;
        if (*p >= '0' && *p <= '9')
            d = *p - '0';
        else if (*p >= 'a' && *p <= 'z')
            d = 10 + (*p - 'a');
        else if (*p >= 'A' && *p <= 'Z')
            d = 10 + (*p - 'A');
        if (d < 0 || d >= base)
            break;
        acc = acc * (unsigned)base + (unsigned)d;
        ++p;
    }
    if (endp)
        *endp = (char*)p;
    return neg ? (0ULL - acc) : acc;
}

__declspec(dllexport) long long strtoll(const char* s, char** endp, int base)
{
    return (long long)strtoull(s, endp, base);
}

__declspec(dllexport) unsigned long strtoul(const char* s, char** endp, int base)
{
    return (unsigned long)strtoull(s, endp, base);
}

__declspec(dllexport) long strtol(const char* s, char** endp, int base)
{
    return (long)strtoull(s, endp, base);
}

__declspec(dllexport) double strtod(const char* s, char** endp)
{
    const char* p = s;
    while (isspace((unsigned char)*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    double val = 0.0;
    while (*p >= '0' && *p <= '9')
    {
        val = val * 10.0 + (double)(*p - '0');
        ++p;
    }
    if (*p == '.')
    {
        ++p;
        double scale = 0.1;
        while (*p >= '0' && *p <= '9')
        {
            val += (double)(*p - '0') * scale;
            scale *= 0.1;
            ++p;
        }
    }
    if (*p == 'e' || *p == 'E')
    {
        ++p;
        int eneg = 0;
        if (*p == '-')
        {
            eneg = 1;
            ++p;
        }
        else if (*p == '+')
            ++p;
        int exp = 0;
        while (*p >= '0' && *p <= '9')
        {
            exp = exp * 10 + (*p - '0');
            ++p;
        }
        double mul = 1.0;
        for (int i = 0; i < exp && i < 308; ++i)
            mul *= 10.0;
        val = eneg ? (val / mul) : (val * mul);
    }
    if (endp)
        *endp = (char*)p;
    return neg ? -val : val;
}

__declspec(dllexport) float strtof(const char* s, char** endp)
{
    return (float)strtod(s, endp);
}

__declspec(dllexport) int atoi(const char* s)
{
    return (int)strtol(s, (char**)0, 10);
}
__declspec(dllexport) long atol(const char* s)
{
    return strtol(s, (char**)0, 10);
}
__declspec(dllexport) long long atoll(const char* s)
{
    return strtoll(s, (char**)0, 10);
}
__declspec(dllexport) double atof(const char* s)
{
    return strtod(s, (char**)0);
}

__declspec(dllexport) unsigned long long wcstoull(const wchar_t16* s, wchar_t16** endp, int base)
{
    char buf[128];
    size_t i = 0;
    while (i < 127 && s[i] != 0)
    {
        buf[i] = (char)(s[i] <= 0x7Fu ? s[i] : '?');
        ++i;
    }
    buf[i] = '\0';
    char* ep = (char*)0;
    unsigned long long v = strtoull(buf, &ep, base);
    if (endp)
        *endp = (wchar_t16*)(s + (size_t)(ep - buf));
    return v;
}

__declspec(dllexport) long long wcstoll(const wchar_t16* s, wchar_t16** endp, int base)
{
    return (long long)wcstoull(s, endp, base);
}

__declspec(dllexport) unsigned long wcstoul(const wchar_t16* s, wchar_t16** endp, int base)
{
    return (unsigned long)wcstoull(s, endp, base);
}

__declspec(dllexport) long wcstol(const wchar_t16* s, wchar_t16** endp, int base)
{
    return (long)wcstoull(s, endp, base);
}

__declspec(dllexport) double wcstod(const wchar_t16* s, wchar_t16** endp)
{
    char buf[128];
    size_t i = 0;
    while (i < 127 && s[i] != 0)
    {
        buf[i] = (char)(s[i] <= 0x7Fu ? s[i] : '?');
        ++i;
    }
    buf[i] = '\0';
    char* ep = (char*)0;
    double v = strtod(buf, &ep);
    if (endp)
        *endp = (wchar_t16*)(s + (size_t)(ep - buf));
    return v;
}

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

static unsigned g_rand_seed = 1u;
__declspec(dllexport) void srand(unsigned s)
{
    g_rand_seed = s;
}
__declspec(dllexport) int rand(void)
{
    g_rand_seed = g_rand_seed * 214013u + 2531011u;
    return (int)((g_rand_seed >> 16) & 0x7FFFu);
}

static void swap_bytes(unsigned char* a, unsigned char* b, size_t sz)
{
    for (size_t i = 0; i < sz; ++i)
    {
        unsigned char t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

__declspec(dllexport) void qsort(void* base, size_t nmemb, size_t size, int(__cdecl* cmp)(const void*, const void*))
{
    if (!base || nmemb < 2 || size == 0 || !cmp)
        return;
    unsigned char* arr = (unsigned char*)base;
    /* Iterative heapsort: O(n log n) worst-case, O(1) stack. */
    for (size_t start = nmemb / 2u; start > 0; --start)
    {
        size_t root = start - 1u;
        for (;;)
        {
            size_t child = root * 2u + 1u;
            if (child >= nmemb)
                break;
            if (child + 1u < nmemb && cmp(arr + child * size, arr + (child + 1u) * size) < 0)
                ++child;
            if (cmp(arr + root * size, arr + child * size) < 0)
            {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            }
            else
                break;
        }
    }
    for (size_t end = nmemb - 1u; end > 0; --end)
    {
        swap_bytes(arr, arr + end * size, size);
        size_t root = 0;
        for (;;)
        {
            size_t child = root * 2u + 1u;
            if (child >= end)
                break;
            if (child + 1u < end && cmp(arr + child * size, arr + (child + 1u) * size) < 0)
                ++child;
            if (cmp(arr + root * size, arr + child * size) < 0)
            {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            }
            else
                break;
        }
    }
}

__declspec(dllexport) void* bsearch(const void* key, const void* base, size_t nmemb, size_t size,
                                    int(__cdecl* cmp)(const void*, const void*))
{
    const unsigned char* arr = (const unsigned char*)base;
    size_t lo = 0, hi = nmemb;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2u;
        int r = cmp(key, arr + mid * size);
        if (r == 0)
            return (void*)(arr + mid * size);
        if (r < 0)
            hi = mid;
        else
            lo = mid + 1u;
    }
    return (void*)0;
}

/* ------------------------------------------------------------------
 * CRT startup, argv/wargv from proc-env page (0x65000000), exit
 * ------------------------------------------------------------------ */

static int g_errno = 0;
static unsigned long g_doserrno = 0;
static int g_commode = 0;
static int g_fmode = 0;
static int g_new_mode = 0;

__declspec(dllexport) int* _errno(void)
{
    return &g_errno;
}
__declspec(dllexport) unsigned long* __doserrno(void)
{
    return &g_doserrno;
}
__declspec(dllexport) int* __p__commode(void)
{
    return &g_commode;
}
__declspec(dllexport) int* __p__fmode(void)
{
    return &g_fmode;
}
__declspec(dllexport) int _set_fmode(int m)
{
    g_fmode = m;
    return 0;
}
__declspec(dllexport) int _get_fmode(int* m)
{
    if (m)
        *m = g_fmode;
    return 0;
}
__declspec(dllexport) void _set_app_type(int t)
{
    (void)t;
}
__declspec(dllexport) int _set_new_mode(int m)
{
    int prev = g_new_mode;
    g_new_mode = m;
    return prev;
}
__declspec(dllexport) int _query_new_mode(void)
{
    return g_new_mode;
}
__declspec(dllexport) int _callnewh(size_t sz)
{
    (void)sz;
    return 0;
}
__declspec(dllexport) int _configthreadlocale(int f)
{
    (void)f;
    return 0;
}
__declspec(dllexport) void* _set_invalid_parameter_handler(void* fn)
{
    (void)fn;
    return (void*)0;
}
__declspec(dllexport) void _invalid_parameter_noinfo(void) {}
__declspec(dllexport) void _invalid_parameter_noinfo_noreturn(void)
{
    duet_syscall1(0 /* SYS_EXIT */, 3u);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}
__declspec(dllexport) int _controlfp_s(unsigned* cur, unsigned newv, unsigned mask)
{
    (void)newv;
    (void)mask;
    if (cur)
        *cur = 0x0008001Fu;
    return 0;
}
__declspec(dllexport) void __setusermatherr(void* fn)
{
    (void)fn;
}
__declspec(dllexport) int _seh_filter_exe(unsigned long code, void* ptrs)
{
    (void)code;
    (void)ptrs;
    return 1;
}
__declspec(dllexport) int _seh_filter_dll(unsigned long code, void* ptrs)
{
    (void)code;
    (void)ptrs;
    return 1;
}
__declspec(dllexport) unsigned ___lc_codepage_func(void)
{
    return 65001u;
}
__declspec(dllexport) int ___mb_cur_max_func(void)
{
    return 1;
}
/* Locale model: the only locale with data in this CRT is "C" (ASCII
 * ctype, "." decimal point, no grouping). setlocale accepts "C", "POSIX"
 * and "" (the user-default locale, which is "C" here) for LC_ALL (0) and
 * each category LC_COLLATE..LC_TIME (1..5); any other name, or a
 * category outside 0..5, fails with NULL instead of pretending to
 * switch. A NULL locale queries the current name, which is always "C". */
static int u32_locale_is_c(const char* s)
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
    return u32_locale_is_c(locale) ? c_locale : (char*)0;
}

typedef struct _lconv32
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
    /* UCRT appends the wide spellings (locale.h struct lconv). */
    unsigned short* _W_decimal_point;
    unsigned short* _W_thousands_sep;
    unsigned short* _W_int_curr_symbol;
    unsigned short* _W_currency_symbol;
    unsigned short* _W_mon_decimal_point;
    unsigned short* _W_mon_thousands_sep;
    unsigned short* _W_positive_sign;
    unsigned short* _W_negative_sign;
} lconv32;

/* The "C" locale's lconv (C11 7.11.2.1): only decimal_point is
 * non-empty; every char member is CHAR_MAX ("not available"). The
 * previous table stopped after negative_sign (callers reading
 * frac_digits / *_sign_posn read past it) and gave mon_decimal_point
 * "." instead of "". */
__declspec(dllexport) lconv32* localeconv(void)
{
    static char dot[] = ".";
    static char empty[] = "";
    static unsigned short wdot[2] = {'.', 0};
    static unsigned short wempty[1] = {0};
    static lconv32 lc = {dot,   empty,  empty,  empty,  empty,  empty,  empty,  empty, empty,
                         empty, 127,    127,    127,    127,    127,    127,    127,   127,
                         wdot,  wempty, wempty, wempty, wempty, wempty, wempty, wempty};
    return &lc;
}

static int g_argc32 = 0;
static char* g_argv32[25];
static wchar_t16* g_wargv32[25];
static char g_arg_storage[512];
static wchar_t16 g_warg_storage[512];
static char** g_argv32_ptr = g_argv32;
static wchar_t16** g_wargv32_ptr = g_wargv32;
static char g_empty_env_a[2] = {0, 0};
static wchar_t16 g_empty_env_w[2] = {0, 0};

static void ucrt32_init_argv(void)
{
    if (g_argc32 > 0)
        return;
    const unsigned char* env = (const unsigned char*)DUET32_PROCENV_VA;
    unsigned cmd_va = *(const unsigned*)(env + 0x520u);
    const char* cmd = (cmd_va >= DUET32_PROCENV_VA && cmd_va < DUET32_PROCENV_VA + 0x1000u)
                          ? (const char*)cmd_va
                          : (const char*)(env + 0x380u);
    if (!cmd || cmd[0] == '\0')
        cmd = "a.exe";
    size_t ap = 0, wp = 0;
    int cnt = 0;
    const char* p = cmd;
    while (*p && cnt < 24)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (!*p)
            break;
        g_argv32[cnt] = g_arg_storage + ap;
        g_wargv32[cnt] = g_warg_storage + wp;
        int in_q = 0;
        while (*p && (in_q || (*p != ' ' && *p != '\t')))
        {
            if (*p == '"')
            {
                in_q = !in_q;
                ++p;
                continue;
            }
            if (ap + 1 < sizeof(g_arg_storage))
                g_arg_storage[ap++] = *p;
            if (wp + 1 < 512)
                g_warg_storage[wp++] = (wchar_t16)(unsigned char)*p;
            ++p;
        }
        if (ap < sizeof(g_arg_storage))
            g_arg_storage[ap++] = '\0';
        if (wp < 512)
            g_warg_storage[wp++] = 0;
        ++cnt;
    }
    if (cnt == 0)
    {
        g_argv32[0] = "a.exe";
        static wchar_t16 kDefW[] = {'a', '.', 'e', 'x', 'e', 0};
        g_wargv32[0] = kDefW;
        cnt = 1;
    }
    g_argv32[cnt] = (char*)0;
    g_wargv32[cnt] = (wchar_t16*)0;
    g_argc32 = cnt;
}

__declspec(dllexport) int _configure_narrow_argv(int mode)
{
    (void)mode;
    ucrt32_init_argv();
    return 0;
}

__declspec(dllexport) int _configure_wide_argv(int mode)
{
    (void)mode;
    ucrt32_init_argv();
    return 0;
}

__declspec(dllexport) int _initialize_narrow_environment(void)
{
    return 0;
}
__declspec(dllexport) int _initialize_wide_environment(void)
{
    return 0;
}
__declspec(dllexport) char* _get_initial_narrow_environment(void)
{
    return g_empty_env_a;
}
__declspec(dllexport) wchar_t16* _get_initial_wide_environment(void)
{
    return g_empty_env_w;
}

__declspec(dllexport) int* __p___argc(void)
{
    ucrt32_init_argv();
    return &g_argc32;
}

__declspec(dllexport) char*** __p___argv(void)
{
    ucrt32_init_argv();
    return &g_argv32_ptr;
}

__declspec(dllexport) wchar_t16*** __p___wargv(void)
{
    ucrt32_init_argv();
    return &g_wargv32_ptr;
}

__declspec(dllexport) char* getenv(const char* name)
{
    (void)name;
    return (char*)0;
}

__declspec(dllexport) wchar_t16* _wgetenv(const wchar_t16* name)
{
    (void)name;
    return (wchar_t16*)0;
}

typedef void(__cdecl* InitFn)(void);
typedef int(__cdecl* InitFnE)(void);

__declspec(dllexport) void _initterm(InitFn* first, InitFn* last)
{
    while (first < last)
    {
        if (*first)
            (*first)();
        ++first;
    }
}

__declspec(dllexport) int _initterm_e(InitFnE* first, InitFnE* last)
{
    while (first < last)
    {
        if (*first)
        {
            int r = (*first)();
            if (r != 0)
                return r;
        }
        ++first;
    }
    return 0;
}

typedef struct _onexit_table32
{
    InitFn* first;
    InitFn* last;
    InitFn* end;
} onexit_table32;

static InitFn g_atexit_fns[64];
static int g_atexit_n = 0;

__declspec(dllexport) int _initialize_onexit_table(onexit_table32* tbl)
{
    if (tbl)
    {
        tbl->first = (InitFn*)0;
        tbl->last = (InitFn*)0;
        tbl->end = (InitFn*)0;
    }
    return 0;
}

__declspec(dllexport) int _register_onexit_function(onexit_table32* tbl, InitFn fn)
{
    (void)tbl;
    if (fn && g_atexit_n < 64)
        g_atexit_fns[g_atexit_n++] = fn;
    return 0;
}

__declspec(dllexport) int _execute_onexit_table(onexit_table32* tbl)
{
    (void)tbl;
    while (g_atexit_n > 0)
    {
        InitFn fn = g_atexit_fns[--g_atexit_n];
        if (fn)
            fn();
    }
    return 0;
}

__declspec(dllexport) int _crt_atexit(InitFn fn)
{
    return _register_onexit_function((onexit_table32*)0, fn);
}

__declspec(dllexport) int _crt_at_quick_exit(InitFn fn)
{
    return _register_onexit_function((onexit_table32*)0, fn);
}

__declspec(dllexport) void _cexit(void)
{
    (void)_execute_onexit_table((onexit_table32*)0);
}

__declspec(dllexport) void _c_exit(void) {}

__declspec(dllexport) void _exit(int code)
{
    duet_syscall1(0 /* SYS_EXIT */, (unsigned)code);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

__declspec(dllexport) void exit(int code)
{
    _cexit();
    _exit(code);
}

__declspec(dllexport) void abort(void)
{
    _exit(3);
}

__declspec(dllexport) void terminate(void)
{
    abort();
}

/* ------------------------------------------------------------------
 * File I/O & Formatted Stdio
 * ------------------------------------------------------------------ */

typedef struct _Ucrt32File
{
    int fd;
    int eof;
    int err;
    int unget;
    int used;
} Ucrt32File;

static Ucrt32File g_files[32] = {
    {0, 0, 0, -1, 1},
    {1, 0, 0, -1, 1},
    {2, 0, 0, -1, 1},
};
static unsigned g_fd_handles[32] = {0, 0, 0};

__declspec(dllexport) void* __acrt_iob_func(unsigned idx)
{
    if (idx >= 3u)
        idx = 1u;
    return (void*)&g_files[idx];
}

/* Drive letters map to volumes exactly as in kernel32 and msvcrt. Returns the
 * length the kernel takes with the pointer, 0 for an empty or oversized name. */
static unsigned ucrt32_norm_path(const char* in, char* out, unsigned cap)
{
    return (unsigned)Duet32NormalizePathA(in, out, (int)cap);
}

/* The second spelling of a name that is on no volume: the kernel routes no
 * relative name, and a rooted one means the current drive, so both are retried
 * under /disk/0. Returns 0 when there is none (already on a volume, too long). */
static unsigned ucrt32_disk0_path(const char* kpath, char* out, unsigned cap)
{
    if (strncmp(kpath, "/disk/", 6) == 0)
        return 0u;
    while (kpath[0] == '.' && kpath[1] == '/')
        kpath += 2;
    while (kpath[0] == '/')
        ++kpath;
    unsigned n = 0;
    for (const char* prefix = "/disk/0/"; *prefix && n + 1u < cap; ++prefix)
        out[n++] = *prefix;
    while (*kpath && n + 1u < cap)
        out[n++] = *kpath++;
    out[n] = '\0';
    return *kpath ? 0u : n;
}

static long long ucrt32_seek64_handle(ULONG handle, long long offset, int origin)
{
    if (origin < 0 || origin > 2)
        return -1LL;
    long long io = offset;
    int rc = duet_syscall4(240 /* SYS_WIN32_EXT_OP */, 1u /* FileSeek64 */, (ucrt32_uarg_t)handle,
                           (ucrt32_uarg_t)(unsigned long)&io, (ucrt32_uarg_t)(ULONG)origin);
    return rc == 0 ? io : -1LL;
}

/* Creates (when asked) or opens one spelling of a name. */
static int ucrt32_open_at(const char* kpath, unsigned len, int create, int* created)
{
    int h = -1;
    if (create)
    {
        h = duet_syscall4(44 /* SYS_FILE_CREATE */, (ucrt32_uarg_t)(unsigned long)kpath, len, 0u, 0u);
        *created = h >= 0;
    }
    if (h < 0)
        h = duet_syscall2(20 /* SYS_FILE_OPEN */, (ucrt32_uarg_t)(unsigned long)kpath, len);
    return h;
}

__declspec(dllexport) int _open(const char* path, int oflag, ...)
{
    char kpath[256];
    const unsigned len = ucrt32_norm_path(path, kpath, sizeof(kpath));
    if (len == 0u)
    {
        g_errno = 2; /* ENOENT */
        return -1;
    }
    const int create = (oflag & 0x0100) != 0; /* _O_CREAT */
    int created = 0;
    int h = ucrt32_open_at(kpath, len, create, &created);
    if (h < 0)
    {
        char alt[256];
        const unsigned alt_len = ucrt32_disk0_path(kpath, alt, sizeof(alt));
        if (alt_len != 0u)
            h = ucrt32_open_at(alt, alt_len, create, &created);
    }
    if (h < 0)
    {
        g_errno = 2;
        return -1;
    }
    if (!created && create && (oflag & 0x0400) != 0) /* _O_EXCL */
    {
        duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
        g_errno = 17; /* EEXIST */
        return -1;
    }
    /* _O_TRUNC, only with write access. */
    if (!created && (oflag & 0x0200) != 0 && (oflag & 0x0003) != 0 &&
        duet_syscall2(232 /* SYS_FILE_TRUNCATE */, (unsigned)h, 0u) != 0)
    {
        duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
        g_errno = 13; /* EACCES */
        return -1;
    }
    for (int fd = 3; fd < 32; ++fd)
    {
        if (g_fd_handles[fd] == 0)
        {
            g_fd_handles[fd] = (unsigned)h;
            /* GAP: _O_APPEND positions at end-of-file once, not before every write. */
            if ((oflag & 0x0008) != 0)
                (void)ucrt32_seek64_handle((ULONG)h, 0, 2);
            return fd;
        }
    }
    duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    g_errno = 24; /* EMFILE */
    return -1;
}

/* Narrows a wide name as kernel32 does. A name with no byte form, or one that
 * does not fit, is refused with ENOENT: a substituted or cut name would open,
 * and with "w" empty, another file. */
static int ucrt32_narrow_path(const wchar_t16* path, char* out, unsigned cap)
{
    if (Duet32WideToAscii(path, out, (int)cap) > 0)
        return 1;
    g_errno = 2; /* ENOENT */
    return 0;
}

__declspec(dllexport) int _wopen(const wchar_t16* path, int oflag, ...)
{
    char abuf[256];
    return ucrt32_narrow_path(path, abuf, sizeof(abuf)) ? _open(abuf, oflag) : -1;
}

/* The kernel moves at most this many bytes per read or write call. */
#define UCRT32_IO_CHUNK 4096u

/* SYS_WRITE (2) or SYS_FILE_WRITE (43) until all of `cnt` is taken. */
static int ucrt32_write_all(unsigned nr, unsigned target, const void* buf, unsigned cnt)
{
    unsigned done = 0;
    while (done < cnt)
    {
        const int rv =
            duet_syscall3(nr, target, (ucrt32_uarg_t)(unsigned long)((const unsigned char*)buf + done), cnt - done);
        if (rv <= 0)
            return done > 0 ? (int)done : rv;
        done += (unsigned)rv;
    }
    return (int)done;
}

/* Kind of the handle as SYS_WIN32_EXT_OP op 15 reports it; see _read. */
#define UCRT32_FILE_TYPE_DISK 1u

__declspec(dllexport) int _read(int fd, void* buf, unsigned cnt)
{
    if (fd < 0 || fd >= 32 || !buf)
        return -1;
    if (fd == 0)
        return 0;
    if (g_fd_handles[fd] == 0)
        return -1;
    int is_disk = 0;
    unsigned done = 0;
    while (done < cnt)
    {
        const unsigned want = cnt - done < UCRT32_IO_CHUNK ? cnt - done : UCRT32_IO_CHUNK;
        const int rv = duet_syscall3(21 /* SYS_FILE_READ */, g_fd_handles[fd],
                                     (ucrt32_uarg_t)(unsigned long)((unsigned char*)buf + done), want);
        if (rv < 0)
            return done > 0 ? (int)done : rv;
        done += (unsigned)rv;
        /* Short: end of file, or all a stream had. */
        if ((unsigned)rv < want)
            break;
        /* A whole chunk: a file may have more, but a pipe or terminal that is
         * empty now would make the next read wait for the other side. */
        if (done < cnt && !is_disk)
        {
            unsigned state[4] = {0u, 0u, 0u, 0u}; /* kind, flags, bytes waiting, bytes copied */
            if (duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 15u /* PipeState */, g_fd_handles[fd],
                              (ucrt32_uarg_t)(unsigned long)state, 0u, 0u) != 0)
                break;
            is_disk = state[0] == UCRT32_FILE_TYPE_DISK;
            if (!is_disk && state[2] == 0u)
                break;
        }
    }
    return (int)done;
}

__declspec(dllexport) int _write(int fd, const void* buf, unsigned cnt)
{
    if (fd < 0 || fd >= 32 || !buf)
        return -1;
    if (fd == 1 || fd == 2)
        return ucrt32_write_all(2 /* SYS_WRITE */, 1u, buf, cnt);
    if (g_fd_handles[fd] == 0)
        return -1;
    return ucrt32_write_all(43 /* SYS_FILE_WRITE */, g_fd_handles[fd], buf, cnt);
}

__declspec(dllexport) int _close(int fd)
{
    if (fd < 3 || fd >= 32 || g_fd_handles[fd] == 0)
        return -1;
    duet_syscall1(22 /* SYS_FILE_CLOSE */, g_fd_handles[fd]);
    g_fd_handles[fd] = 0;
    return 0;
}

__declspec(dllexport) long _lseek(int fd, long offset, int origin)
{
    if (fd < 3 || fd >= 32 || g_fd_handles[fd] == 0)
    {
        g_errno = 9; /* EBADF */
        return -1;
    }
    /* SYS_FILE_SEEK sees an i386 offset zero-extended, so a negative one would
     * jump forward; the 64-bit seek keeps the sign. */
    const long long pos = ucrt32_seek64_handle(g_fd_handles[fd], offset, origin);
    if (pos < 0 || pos > 0x7FFFFFFFLL)
    {
        g_errno = 22; /* EINVAL */
        return -1;
    }
    return (long)pos;
}

__declspec(dllexport) long long _lseeki64(int fd, long long offset, int origin)
{
    if (fd < 3 || fd >= 32 || g_fd_handles[fd] == 0)
        return -1LL;
    return ucrt32_seek64_handle(g_fd_handles[fd], offset, origin);
}

__declspec(dllexport) int _chsize_s(int fd, long long size)
{
    if (fd < 3 || fd >= 32 || g_fd_handles[fd] == 0)
        return 9; /* EBADF */
    if (size < 0)
        return 22; /* EINVAL */
    /* SYS_FILE_TRUNCATE takes a 32-bit length over the i386 syscall ABI; fail
     * closed instead of silently wrapping >= 4 GiB into a small truncation. */
    if (size > 0xFFFFFFFFLL)
        return 27; /* EFBIG */
    int rv = duet_syscall2(232 /* SYS_FILE_TRUNCATE */, g_fd_handles[fd], (ULONG)size);
    return rv < 0 ? 5 : 0;
}

__declspec(dllexport) int _isatty(int fd)
{
    return (fd >= 0 && fd <= 2) ? 1 : 0;
}
__declspec(dllexport) int _setmode(int fd, int mode)
{
    (void)fd;
    return mode;
}
__declspec(dllexport) int _fileno(void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    return fp ? fp->fd : -1;
}
__declspec(dllexport) int fileno(void* f)
{
    return _fileno(f);
}

__declspec(dllexport) long _get_osfhandle(int fd)
{
    if (fd == 0)
        return (long)0xFFFFFFF6u;
    if (fd == 1)
        return (long)0xFFFFFFF5u;
    if (fd == 2)
        return (long)0xFFFFFFF4u;
    if (fd >= 3 && fd < 32 && g_fd_handles[fd] != 0)
        return (long)g_fd_handles[fd];
    return -1L;
}

__declspec(dllexport) int _open_osfhandle(long osf, int flags)
{
    (void)flags;
    if (osf == -1L || osf == 0L)
        return -1;
    for (int fd = 3; fd < 32; ++fd)
    {
        if (g_fd_handles[fd] == 0)
        {
            g_fd_handles[fd] = (unsigned)osf;
            return fd;
        }
    }
    return -1;
}

/* st_mode as the UCRT derives it from file attributes. */
static unsigned short ucrt32_mode_from_attrs(unsigned attrs)
{
    if ((attrs & 0x10u) != 0u)
        return 0x41FFu;                               /* _S_IFDIR | rwx */
    return (attrs & 0x01u) != 0u ? 0x8124u : 0x81B6u; /* _S_IFREG, r or rw */
}

static int ucrt32_query_path(const char* path, unsigned short* mode, unsigned long long* size)
{
    char kpath[256];
    const unsigned len = ucrt32_norm_path(path, kpath, sizeof(kpath));
    unsigned char info[56]; /* FILE_NETWORK_OPEN_INFORMATION */
    int status = -1;
    if (len != 0u)
    {
        status = duet_syscall4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, (ucrt32_uarg_t)(unsigned long)kpath, len,
                               (ucrt32_uarg_t)(unsigned long)info, (unsigned)sizeof(info));
        char alt[256];
        const unsigned alt_len = status != 0 ? ucrt32_disk0_path(kpath, alt, sizeof(alt)) : 0u;
        if (alt_len != 0u)
            status = duet_syscall4(151, (ucrt32_uarg_t)(unsigned long)alt, alt_len, (ucrt32_uarg_t)(unsigned long)info,
                                   (unsigned)sizeof(info));
    }
    if (status != 0)
    {
        g_errno = 2; /* ENOENT */
        return -1;
    }
    unsigned attrs = 0;
    memcpy(size, info + 40, sizeof(*size)); /* EndOfFile */
    memcpy(&attrs, info + 48, sizeof(attrs));
    *mode = ucrt32_mode_from_attrs(attrs);
    return 0;
}

static int ucrt32_query_fd(int fd, unsigned short* mode, unsigned long long* size)
{
    *size = 0;
    if (fd >= 0 && fd <= 2)
    {
        *mode = 0x21B6u; /* _S_IFCHR */
        return 0;
    }
    unsigned pair[2] = {0u, 0u};
    if (fd < 0 || fd >= 32 || g_fd_handles[fd] == 0 ||
        duet_syscall2(24 /* SYS_FILE_FSTAT */, g_fd_handles[fd], (ucrt32_uarg_t)(unsigned long)pair) != 0)
    {
        g_errno = 9; /* EBADF */
        return -1;
    }
    *mode = 0x81B6u;
    *size = ((unsigned long long)pair[1] << 32) | pair[0];
    return 0;
}

/* struct _stat64 (56 bytes): st_mode@6, st_nlink@8, 64-bit st_size@24. */
static void ucrt32_fill_stat64(void* st, unsigned short mode, unsigned long long size)
{
    unsigned char* out = (unsigned char*)st;
    const unsigned short nlink = 1u;
    memset(out, 0, 56);
    memcpy(out + 6, &mode, sizeof(mode));
    memcpy(out + 8, &nlink, sizeof(nlink));
    memcpy(out + 24, &size, sizeof(size));
}

/* struct _stat64i32 (48 bytes): st_mode@6, st_nlink@8, 32-bit st_size@20. */
static int ucrt32_fill_stat64i32(void* st, unsigned short mode, unsigned long long size)
{
    if (size > 0x7FFFFFFFULL)
    {
        g_errno = 132; /* EOVERFLOW */
        return -1;
    }
    unsigned char* out = (unsigned char*)st;
    const unsigned short nlink = 1u;
    const unsigned size32 = (unsigned)size;
    memset(out, 0, 48);
    memcpy(out + 6, &mode, sizeof(mode));
    memcpy(out + 8, &nlink, sizeof(nlink));
    memcpy(out + 20, &size32, sizeof(size32));
    return 0;
}

__declspec(dllexport) int _fstat64(int fd, void* st)
{
    unsigned short mode = 0;
    unsigned long long size = 0;
    if (!st || ucrt32_query_fd(fd, &mode, &size) != 0)
        return -1;
    ucrt32_fill_stat64(st, mode, size);
    return 0;
}

__declspec(dllexport) int _fstat64i32(int fd, void* st)
{
    unsigned short mode = 0;
    unsigned long long size = 0;
    if (!st || ucrt32_query_fd(fd, &mode, &size) != 0)
        return -1;
    return ucrt32_fill_stat64i32(st, mode, size);
}

__declspec(dllexport) int _stat64(const char* path, void* st)
{
    unsigned short mode = 0;
    unsigned long long size = 0;
    if (!path || !st || ucrt32_query_path(path, &mode, &size) != 0)
        return -1;
    ucrt32_fill_stat64(st, mode, size);
    return 0;
}

__declspec(dllexport) int _stat64i32(const char* path, void* st)
{
    unsigned short mode = 0;
    unsigned long long size = 0;
    if (!path || !st || ucrt32_query_path(path, &mode, &size) != 0)
        return -1;
    return ucrt32_fill_stat64i32(st, mode, size);
}

__declspec(dllexport) int _wstat64(const wchar_t16* path, void* st)
{
    char abuf[256];
    return ucrt32_narrow_path(path, abuf, sizeof(abuf)) ? _stat64(abuf, st) : -1;
}

__declspec(dllexport) int _wstat64i32(const wchar_t16* path, void* st)
{
    char abuf[256];
    return ucrt32_narrow_path(path, abuf, sizeof(abuf)) ? _stat64i32(abuf, st) : -1;
}

__declspec(dllexport) void* fopen(const char* path, const char* mode)
{
    int oflag = 0;
    if (mode && mode[0] == 'w')
        oflag = 0x0302; /* _O_CREAT | _O_TRUNC | _O_RDWR */
    else if (mode && mode[0] == 'a')
        oflag = 0x010A; /* _O_CREAT | _O_APPEND | _O_RDWR */
    int fd = _open(path, oflag);
    if (fd < 0)
        return (void*)0;
    for (int i = 3; i < 32; ++i)
    {
        if (!g_files[i].used)
        {
            g_files[i].fd = fd;
            g_files[i].eof = 0;
            g_files[i].err = 0;
            g_files[i].unget = -1;
            g_files[i].used = 1;
            return &g_files[i];
        }
    }
    _close(fd);
    return (void*)0;
}

__declspec(dllexport) void* _wfopen(const wchar_t16* path, const wchar_t16* mode)
{
    char pbuf[256], mbuf[16];
    if (!ucrt32_narrow_path(path, pbuf, sizeof(pbuf)))
        return (void*)0;
    size_t i = 0;
    while (i < 15 && mode && mode[i])
    {
        mbuf[i] = (char)(mode[i] <= 0x7Fu ? mode[i] : '?');
        ++i;
    }
    mbuf[i] = '\0';
    return fopen(pbuf, mbuf);
}

__declspec(dllexport) int fclose(void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp || !fp->used)
        return -1;
    if (fp->fd >= 3)
        _close(fp->fd);
    fp->used = 0;
    return 0;
}

__declspec(dllexport) size_t fread(void* ptr, size_t sz, size_t n, void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp || !ptr || sz == 0 || n == 0)
        return 0;
    int got = _read(fp->fd, ptr, (unsigned)(sz * n));
    if (got <= 0)
    {
        fp->eof = 1;
        return 0;
    }
    return (size_t)got / sz;
}

__declspec(dllexport) size_t fwrite(const void* ptr, size_t sz, size_t n, void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp || !ptr || sz == 0 || n == 0)
        return 0;
    int put = _write(fp->fd, ptr, (unsigned)(sz * n));
    if (put < 0)
    {
        fp->err = 1;
        return 0;
    }
    return (size_t)put / sz;
}

__declspec(dllexport) int fseek(void* f, long off, int whence)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp)
        return -1;
    fp->eof = 0;
    return _lseek(fp->fd, off, whence) < 0 ? -1 : 0;
}

__declspec(dllexport) int _fseeki64(void* f, long long off, int whence)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp || !fp->used)
        return -1;
    fp->eof = 0;
    fp->unget = -1;
    return _lseeki64(fp->fd, off, whence) >= 0 ? 0 : -1;
}
__declspec(dllexport) long ftell(void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    return fp ? _lseek(fp->fd, 0, 1) : -1L;
}
__declspec(dllexport) long long _ftelli64(void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    return (fp && fp->used) ? _lseeki64(fp->fd, 0LL, 1) : -1LL;
}
__declspec(dllexport) int fflush(void* f)
{
    (void)f;
    return 0;
}
__declspec(dllexport) int feof(void* f)
{
    return f ? ((Ucrt32File*)f)->eof : 1;
}
__declspec(dllexport) int ferror(void* f)
{
    return f ? ((Ucrt32File*)f)->err : 1;
}
__declspec(dllexport) void clearerr(void* f)
{
    if (f)
    {
        ((Ucrt32File*)f)->eof = 0;
        ((Ucrt32File*)f)->err = 0;
    }
}
__declspec(dllexport) int setvbuf(void* f, char* b, int m, size_t s)
{
    (void)f;
    (void)b;
    (void)m;
    (void)s;
    return 0;
}
__declspec(dllexport) int fputc(int c, void* f)
{
    unsigned char b = (unsigned char)c;
    return fwrite(&b, 1, 1, f) == 1 ? (int)b : -1;
}
__declspec(dllexport) int putchar(int c)
{
    return fputc(c, &g_files[1]);
}
__declspec(dllexport) int fputs(const char* s, void* f)
{
    size_t n = strlen(s);
    return fwrite(s, 1, n, f) == n ? 0 : -1;
}
__declspec(dllexport) int puts(const char* s)
{
    fputs(s, &g_files[1]);
    return fputc('\n', &g_files[1]);
}
__declspec(dllexport) int fgetc(void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp)
        return -1;
    if (fp->unget >= 0)
    {
        int c = fp->unget;
        fp->unget = -1;
        return c;
    }
    unsigned char b = 0;
    return fread(&b, 1, 1, f) == 1 ? (int)b : -1;
}
__declspec(dllexport) int ungetc(int c, void* f)
{
    Ucrt32File* fp = (Ucrt32File*)f;
    if (!fp || c < 0)
        return -1;
    fp->unget = c & 0xFF;
    return fp->unget;
}
__declspec(dllexport) char* fgets(char* buf, int n, void* f)
{
    if (!buf || n <= 0)
        return (char*)0;
    int i = 0;
    while (i + 1 < n)
    {
        int c = fgetc(f);
        if (c < 0)
            break;
        buf[i++] = (char)c;
        if (c == '\n')
            break;
    }
    if (i == 0)
        return (char*)0;
    buf[i] = '\0';
    return buf;
}

__declspec(dllexport) int remove(const char* path)
{
    char kpath[256];
    const unsigned len = ucrt32_norm_path(path, kpath, sizeof(kpath));
    if (len == 0u)
    {
        g_errno = 2; /* ENOENT */
        return -1;
    }
    int status = duet_syscall2(143 /* SYS_FILE_UNLINK */, (ucrt32_uarg_t)(unsigned long)kpath, len);
    if (status == (int)0xC0000034u) /* STATUS_OBJECT_NAME_NOT_FOUND */
    {
        char alt[256];
        const unsigned alt_len = ucrt32_disk0_path(kpath, alt, sizeof(alt));
        if (alt_len != 0u)
            status = duet_syscall2(143, (ucrt32_uarg_t)(unsigned long)alt, alt_len);
    }
    if (status == 0)
        return 0;
    g_errno = (status == (int)0xC0000034u) ? 2 : 13; /* STATUS_OBJECT_NAME_NOT_FOUND -> ENOENT, else EACCES */
    return -1;
}

__declspec(dllexport) int rename(const char* oldp, const char* newp)
{
    char ko[256], kn[256];
    const unsigned olen = ucrt32_norm_path(oldp, ko, sizeof(ko));
    const unsigned nlen = ucrt32_norm_path(newp, kn, sizeof(kn));
    if (olen == 0u || nlen == 0u)
    {
        g_errno = 2;
        return -1;
    }
    if (duet_syscall4(144 /* SYS_FILE_RENAME */, (ucrt32_uarg_t)(unsigned long)ko, olen,
                      (ucrt32_uarg_t)(unsigned long)kn, nlen) == 0)
        return 0;
    char ao[256], an[256];
    const unsigned aolen = ucrt32_disk0_path(ko, ao, sizeof(ao));
    const unsigned anlen = ucrt32_disk0_path(kn, an, sizeof(an));
    if ((aolen != 0u || anlen != 0u) &&
        duet_syscall4(144, (ucrt32_uarg_t)(unsigned long)(aolen != 0u ? ao : ko), aolen != 0u ? aolen : olen,
                      (ucrt32_uarg_t)(unsigned long)(anlen != 0u ? an : kn), anlen != 0u ? anlen : nlen) == 0)
        return 0;
    /* The kernel reports one status for a missing source and a taken target. */
    unsigned short mode = 0;
    unsigned long long size = 0;
    if (ucrt32_query_path(oldp, &mode, &size) == 0)
        g_errno = 13; /* EACCES */
    return -1;
}

__declspec(dllexport) char* strerror(int e)
{
    (void)e;
    static char kMsg[] = "error";
    return kMsg;
}

__declspec(dllexport) int strerror_s(char* buf, size_t sz, int e)
{
    (void)e;
    if (!buf || sz == 0)
        return 22;
    strncpy(buf, "error", sz - 1u);
    buf[sz - 1u] = '\0';
    return 0;
}

__declspec(dllexport) void perror(const char* s)
{
    if (s && *s)
    {
        fputs(s, &g_files[2]);
        fputs(": ", &g_files[2]);
    }
    fputs("error\n", &g_files[2]);
}

/* Compact printf engine (handles %s/%ls/%c/%d/%u/%x/%X/%p/%lld/%llu/%f) */
static void u32_put(void* out, size_t at, char ch, int wide_out)
{
    if (wide_out)
        ((wchar_t16*)out)[at] = (wchar_t16)(unsigned char)ch;
    else
        ((char*)out)[at] = ch;
}

static int u32_vfmt(void* out, size_t cap, const char* fmt, va_list ap, int wide_default, int wide_out)
{
    size_t pos = 0;
#define EMIT(ch)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (out && pos + 1 < cap)                                                                                      \
            u32_put(out, pos, (char)(ch), wide_out);                                                                   \
        ++pos;                                                                                                         \
    } while (0)
    for (const char* p = fmt; *p; ++p)
    {
        if (*p != '%')
        {
            EMIT(*p);
            continue;
        }
        ++p;
        if (*p == '%')
        {
            EMIT('%');
            continue;
        }
        int left = 0, zero = 0, width = 0, prec = -1;
        while (*p == '-' || *p == '0' || *p == '+' || *p == ' ' || *p == '#')
        {
            if (*p == '-')
                left = 1;
            else if (*p == '0')
                zero = 1;
            ++p;
        }
        if (*p == '*')
        {
            width = va_arg(ap, int);
            ++p;
        }
        else
            while (*p >= '0' && *p <= '9')
                width = width * 10 + (*p++ - '0');
        if (*p == '.')
        {
            ++p;
            prec = 0;
            if (*p == '*')
            {
                prec = va_arg(ap, int);
                ++p;
            }
            else
                while (*p >= '0' && *p <= '9')
                    prec = prec * 10 + (*p++ - '0');
        }
        int is_ll = 0, is_l = 0, is_h = 0;
        if (p[0] == 'l' && p[1] == 'l')
        {
            is_ll = 1;
            p += 2;
        }
        else if (p[0] == 'I' && p[1] == '6' && p[2] == '4')
        {
            is_ll = 1;
            p += 3;
        }
        else if (*p == 'l')
        {
            is_l = 1;
            ++p;
        }
        else if (*p == 'h')
        {
            is_h = 1;
            ++p;
        }
        else if (*p == 'z' || *p == 't')
        {
            ++p;
        }
        char sp = *p;
        if (!sp)
            break;
        if (sp == 's' || sp == 'S')
        {
            int is_w = (sp == 'S') ? !wide_default : (is_l ? 1 : (is_h ? 0 : wide_default));
            if (is_w)
            {
                const wchar_t16* ws = va_arg(ap, const wchar_t16*);
                static const wchar_t16 kn[] = {'(', 'n', 'u', 'l', 'l', ')', 0};
                if (!ws)
                    ws = kn;
                size_t len = wcslen(ws);
                if (prec >= 0 && (size_t)prec < len)
                    len = (size_t)prec;
                if (!left)
                    for (int k = (int)len; k < width; ++k)
                        EMIT(' ');
                for (size_t k = 0; k < len; ++k)
                    EMIT(ws[k] <= 0x7Fu ? (char)ws[k] : '?');
                if (left)
                    for (int k = (int)len; k < width; ++k)
                        EMIT(' ');
            }
            else
            {
                const char* s = va_arg(ap, const char*);
                if (!s)
                    s = "(null)";
                size_t len = strlen(s);
                if (prec >= 0 && (size_t)prec < len)
                    len = (size_t)prec;
                if (!left)
                    for (int k = (int)len; k < width; ++k)
                        EMIT(' ');
                for (size_t k = 0; k < len; ++k)
                    EMIT(s[k]);
                if (left)
                    for (int k = (int)len; k < width; ++k)
                        EMIT(' ');
            }
        }
        else if (sp == 'c' || sp == 'C')
        {
            int ch = va_arg(ap, int);
            EMIT(ch & 0x7F);
        }
        else if (sp == 'd' || sp == 'i' || sp == 'u' || sp == 'x' || sp == 'X' || sp == 'o' || sp == 'p')
        {
            int is_sig = (sp == 'd' || sp == 'i');
            unsigned base = (sp == 'x' || sp == 'X' || sp == 'p') ? 16u : (sp == 'o' ? 8u : 10u);
            const char* digs = (sp == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            unsigned long long uv = 0;
            int neg = 0;
            if (sp == 'p')
                uv = (unsigned long long)(ULONG)va_arg(ap, void*);
            else if (is_ll)
            {
                if (is_sig)
                {
                    long long sv = va_arg(ap, long long);
                    if (sv < 0)
                    {
                        neg = 1;
                        uv = (unsigned long long)(-sv);
                    }
                    else
                        uv = (unsigned long long)sv;
                }
                else
                    uv = va_arg(ap, unsigned long long);
            }
            else
            {
                if (is_sig)
                {
                    int sv = va_arg(ap, int);
                    if (sv < 0)
                    {
                        neg = 1;
                        uv = (unsigned)(-(long long)sv);
                    }
                    else
                        uv = (unsigned)sv;
                }
                else
                    uv = va_arg(ap, unsigned);
            }
            char tmp[32];
            int n = 0;
            if (uv == 0)
                tmp[n++] = '0';
            else
                while (uv != 0)
                    tmp[n++] = digs[u64_divmod_small(&uv, base)];
            int total = n + (neg ? 1 : 0);
            char pad = (zero && !left) ? '0' : ' ';
            if (neg && pad == '0')
                EMIT('-');
            if (!left)
                for (int k = total; k < width; ++k)
                    EMIT(pad);
            if (neg && pad != '0')
                EMIT('-');
            for (int k = n - 1; k >= 0; --k)
                EMIT(tmp[k]);
            if (left)
                for (int k = total; k < width; ++k)
                    EMIT(' ');
        }
        else if (sp == 'f' || sp == 'F' || sp == 'g' || sp == 'G' || sp == 'e' || sp == 'E')
        {
            double dv = va_arg(ap, double);
            if (dv < 0.0)
            {
                EMIT('-');
                dv = -dv;
            }
            int pr = (prec >= 0) ? prec : 6;
            if (pr > 9)
                pr = 9;
            unsigned long long ip = (unsigned long long)dv;
            double frac = dv - (double)ip;
            char tmp[32];
            int n = 0;
            if (ip == 0)
                tmp[n++] = '0';
            else
                while (ip != 0)
                    tmp[n++] = (char)('0' + u64_divmod_small(&ip, 10u));
            for (int k = n - 1; k >= 0; --k)
                EMIT(tmp[k]);
            if (pr > 0)
            {
                EMIT('.');
                for (int k = 0; k < pr; ++k)
                {
                    frac *= 10.0;
                    int d = (int)frac;
                    if (d > 9)
                        d = 9;
                    EMIT('0' + d);
                    frac -= (double)d;
                }
            }
        }
    }
    if (out && cap > 0)
        u32_put(out, pos < cap ? pos : cap - 1u, '\0', wide_out);
#undef EMIT
    return (int)pos;
}

static void u32_narrow_format(const wchar_t16* fmt, char* out, size_t cap)
{
    size_t i = 0;
    while (i + 1u < cap && fmt && fmt[i])
    {
        out[i] = (char)(fmt[i] <= 0x7Fu ? fmt[i] : '?');
        ++i;
    }
    out[i] = '\0';
}

/* The UCRT's bounded family: at most `maxc` characters plus a NUL in a
 * `cap`-character buffer. A result that hits `maxc` (or _TRUNCATE) is cut and
 * reports -1; one that merely overflows the buffer empties it. */
static int u32_vfmt_bounded(void* buf, size_t cap, size_t maxc, const char* fmt, va_list ap, int wide)
{
    if (maxc == 0 && !buf && cap == 0)
        return 0;
    if (!buf || cap == 0 || !fmt)
        return -1;
    const size_t room = cap > maxc ? maxc + 1u : cap;
    const int n = u32_vfmt(buf, room, fmt, ap, wide, wide);
    if (n >= 0 && (size_t)n < room)
        return n;
    if (cap <= maxc && maxc != (size_t)-1)
        u32_put(buf, 0, '\0', wide);
    return -1;
}

__declspec(dllexport) int __stdio_common_vsprintf(unsigned long long opts, char* buf, size_t cap, const char* fmt,
                                                  void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    return u32_vfmt(buf, cap, fmt, ap, 0, 0);
}

__declspec(dllexport) int __stdio_common_vsprintf_s(unsigned long long opts, char* buf, size_t cap, const char* fmt,
                                                    void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    return u32_vfmt_bounded(buf, cap, cap, fmt, ap, 0);
}

__declspec(dllexport) int __stdio_common_vsnprintf_s(unsigned long long opts, char* buf, size_t cap, size_t maxc,
                                                     const char* fmt, void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    return u32_vfmt_bounded(buf, cap, maxc, fmt, ap, 0);
}

__declspec(dllexport) int __stdio_common_vfprintf(unsigned long long opts, void* stream, const char* fmt, void* loc,
                                                  va_list ap)
{
    (void)opts;
    (void)loc;
    char tmp[1024];
    int n = u32_vfmt(tmp, sizeof(tmp), fmt, ap, 0, 0);
    if (n > 0)
    {
        size_t w = (size_t)n < sizeof(tmp) - 1u ? (size_t)n : sizeof(tmp) - 1u;
        fwrite(tmp, 1, w, stream ? stream : &g_files[1]);
    }
    return n;
}

__declspec(dllexport) int __stdio_common_vswprintf(unsigned long long opts, wchar_t16* buf, size_t cap,
                                                   const wchar_t16* fmt, void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    char afmt[512];
    u32_narrow_format(fmt, afmt, sizeof(afmt));
    return u32_vfmt(buf, cap, afmt, ap, 1, 1);
}

__declspec(dllexport) int __stdio_common_vsnwprintf_s(unsigned long long opts, wchar_t16* buf, size_t cap, size_t maxc,
                                                      const wchar_t16* fmt, void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    char afmt[512];
    u32_narrow_format(fmt, afmt, sizeof(afmt));
    return u32_vfmt_bounded(buf, cap, maxc, afmt, ap, 1);
}

__declspec(dllexport) int __stdio_common_vfwprintf(unsigned long long opts, void* stream, const wchar_t16* fmt,
                                                   void* loc, va_list ap)
{
    (void)opts;
    (void)loc;
    char afmt[512], aout[1024];
    u32_narrow_format(fmt, afmt, sizeof(afmt));
    int n = u32_vfmt(aout, sizeof(aout), afmt, ap, 1, 0);
    if (n > 0)
    {
        size_t w = (size_t)n < sizeof(aout) - 1u ? (size_t)n : sizeof(aout) - 1u;
        fwrite(aout, 1, w, stream ? stream : &g_files[1]);
    }
    return n;
}

__declspec(dllexport) int __stdio_common_vsscanf(unsigned long long opts, const char* buf, size_t buflen,
                                                 const char* fmt, void* loc, va_list ap)
{
    (void)opts;
    (void)buflen;
    (void)loc;
    if (!buf || !fmt)
        return 0;
    const char* s = buf;
    int matched = 0;
    for (const char* p = fmt; *p && *s; ++p)
    {
        if (isspace((unsigned char)*p))
        {
            while (isspace((unsigned char)*s))
                ++s;
            continue;
        }
        if (*p != '%')
        {
            if (*s != *p)
                break;
            ++s;
            continue;
        }
        ++p;
        while (*p == 'l' || *p == 'h')
            ++p;
        if (*p == 'd' || *p == 'i' || *p == 'u' || *p == 'x')
        {
            char* ep = (char*)0;
            int base = (*p == 'x') ? 16 : 10;
            long v = strtol(s, &ep, base);
            if (ep == s)
                break;
            int* out = va_arg(ap, int*);
            if (out)
                *out = (int)v;
            s = ep;
            ++matched;
        }
        else if (*p == 's')
        {
            while (isspace((unsigned char)*s))
                ++s;
            char* out = va_arg(ap, char*);
            int cnt = 0;
            while (*s && !isspace((unsigned char)*s))
            {
                if (out)
                    out[cnt] = *s;
                ++cnt;
                ++s;
            }
            if (out)
                out[cnt] = '\0';
            if (cnt == 0)
                break;
            ++matched;
        }
    }
    return matched;
}

/* ------------------------------------------------------------------
 * Time, threads, multibyte
 * ------------------------------------------------------------------ */

__declspec(dllexport) __time64_t _time64(__time64_t* t)
{
    __time64_t now = 1735689600LL + (long long)((unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) / 100u);
    if (t)
        *t = now;
    return now;
}

__declspec(dllexport) int _gmtime64_s(void* out_tm, const __time64_t* t)
{
    if (!out_tm || !t)
        return 22;
    int* tm = (int*)out_tm;
    for (int i = 0; i < 9; ++i)
        tm[i] = 0;
    tm[5] = 125; /* 2025 */
    tm[3] = 1;
    return 0;
}

__declspec(dllexport) int _localtime64_s(void* out_tm, const __time64_t* t)
{
    return _gmtime64_s(out_tm, t);
}

__declspec(dllexport) __time64_t _mktime64(void* tm)
{
    (void)tm;
    return 1735689600LL;
}

__declspec(dllexport) size_t strftime(char* s, size_t maxn, const char* fmt, const void* tm)
{
    (void)fmt;
    (void)tm;
    if (!s || maxn == 0)
        return 0;
    const char* d = "2025-01-01 00:00:00";
    size_t n = strlen(d);
    if (n >= maxn)
        n = maxn - 1u;
    memcpy(s, d, n);
    s[n] = '\0';
    return n;
}

__declspec(dllexport) long clock(void)
{
    return (long)((unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 10u);
}

__declspec(dllexport) void _tzset(void) {}

__declspec(dllexport) unsigned _beginthreadex(void* sec, unsigned stack_sz, unsigned(__stdcall* start)(void*),
                                              void* arg, unsigned flags, unsigned* tid)
{
    (void)sec;
    (void)flags;
    int h = duet_syscall3(45 /* SYS_THREAD_CREATE */, (ULONG)start, (ULONG)arg, stack_sz);
    if (tid)
        *tid = h > 0 ? (unsigned)h : 0u;
    return h > 0 ? (unsigned)h : 0u;
}

__declspec(dllexport) void _endthreadex(unsigned code)
{
    duet_syscall1(0 /* SYS_EXIT */, code);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

__declspec(dllexport) size_t mbstowcs(wchar_t16* dst, const char* src, size_t n)
{
    size_t i = 0;
    while (src && src[i] && (!dst || i < n))
    {
        if (dst)
            dst[i] = (wchar_t16)(unsigned char)src[i];
        ++i;
    }
    if (dst && i < n)
        dst[i] = 0;
    return i;
}

__declspec(dllexport) size_t wcstombs(char* dst, const wchar_t16* src, size_t n)
{
    size_t i = 0;
    while (src && src[i] && (!dst || i < n))
    {
        if (dst)
            dst[i] = (char)(src[i] <= 0x7Fu ? src[i] : '?');
        ++i;
    }
    if (dst && i < n)
        dst[i] = '\0';
    return i;
}

/* ------------------------------------------------------------------
 * IEEE-754 Transcendental Math Exports
 * ------------------------------------------------------------------ */

__declspec(dllexport) double sin(double x)
{
    return duet_m_sin(x);
}
__declspec(dllexport) double cos(double x)
{
    return duet_m_cos(x);
}
__declspec(dllexport) double tan(double x)
{
    return duet_m_tan(x);
}
__declspec(dllexport) double asin(double x)
{
    return duet_m_asin(x);
}
__declspec(dllexport) double acos(double x)
{
    return duet_m_acos(x);
}
__declspec(dllexport) double atan(double x)
{
    return duet_m_atan(x);
}
__declspec(dllexport) double atan2(double y, double x)
{
    return duet_m_atan2(y, x);
}
__declspec(dllexport) double sinh(double x)
{
    return duet_m_sinh(x);
}
__declspec(dllexport) double cosh(double x)
{
    return duet_m_cosh(x);
}
__declspec(dllexport) double tanh(double x)
{
    return duet_m_tanh(x);
}
__declspec(dllexport) double exp(double x)
{
    return duet_m_exp(x);
}
__declspec(dllexport) double exp2(double x)
{
    return duet_m_exp2(x);
}
__declspec(dllexport) double log(double x)
{
    return duet_m_log(x);
}
__declspec(dllexport) double log2(double x)
{
    return duet_m_log2(x);
}
__declspec(dllexport) double log10(double x)
{
    return duet_m_log10(x);
}
__declspec(dllexport) double pow(double x, double y)
{
    return duet_m_pow(x, y);
}
__declspec(dllexport) double sqrt(double x)
{
    return duet_m_sqrt(x);
}
__declspec(dllexport) double ceil(double x)
{
    return duet_m_ceil(x);
}
__declspec(dllexport) double floor(double x)
{
    return duet_m_floor(x);
}
__declspec(dllexport) double fabs(double x)
{
    return duet_m_fabs(x);
}
__declspec(dllexport) double fmod(double x, double y)
{
    return duet_m_fmod(x, y);
}
__declspec(dllexport) double round(double x)
{
    return duet_m_round(x);
}
__declspec(dllexport) double trunc(double x)
{
    return duet_m_trunc(x);
}
__declspec(dllexport) double hypot(double x, double y)
{
    return duet_m_hypot(x, y);
}
__declspec(dllexport) double ldexp(double x, int e)
{
    return duet_m_ldexp(x, e);
}
__declspec(dllexport) double frexp(double x, int* e)
{
    return duet_m_frexp(x, e);
}
__declspec(dllexport) float sinf(float x)
{
    return (float)duet_m_sin((double)x);
}
__declspec(dllexport) float cosf(float x)
{
    return (float)duet_m_cos((double)x);
}
__declspec(dllexport) float tanf(float x)
{
    return (float)duet_m_tan((double)x);
}
__declspec(dllexport) float expf(float x)
{
    return (float)duet_m_exp((double)x);
}
__declspec(dllexport) float logf(float x)
{
    return (float)duet_m_log((double)x);
}
__declspec(dllexport) float powf(float x, float y)
{
    return (float)duet_m_pow((double)x, (double)y);
}
__declspec(dllexport) float sqrtf(float x)
{
    return (float)duet_m_sqrt((double)x);
}
__declspec(dllexport) float ceilf(float x)
{
    return (float)duet_m_ceil((double)x);
}
__declspec(dllexport) float floorf(float x)
{
    return (float)duet_m_floor((double)x);
}
__declspec(dllexport) float fabsf(float x)
{
    return (float)duet_m_fabs((double)x);
}
__declspec(dllexport) float fmodf(float x, float y)
{
    return (float)duet_m_fmod((double)x, (double)y);
}
__declspec(dllexport) float roundf(float x)
{
    return (float)duet_m_round((double)x);
}
__declspec(dllexport) short _dclass(double x)
{
    return duet_m_dclass(x);
}
__declspec(dllexport) short _fdclass(float x)
{
    return duet_m_fdclass(x);
}
__declspec(dllexport) int _dsign(double x)
{
    return duet_m_dsign(x);
}
__declspec(dllexport) int _fdsign(float x)
{
    return duet_m_fdsign(x);
}
