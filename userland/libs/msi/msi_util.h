/* userland/libs/msi/msi_util.h - integer types and the few string / memory
 * helpers the freestanding msi parsers share. ASCII only, no libc. */
#ifndef DUETOS_MSI_UTIL_H
#define DUETOS_MSI_UTIL_H

#include <stddef.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static inline u32 MsiLe16(const u8* p)
{
    return (u32)p[0] | ((u32)p[1] << 8);
}

static inline u32 MsiLe32(const u8* p)
{
    return MsiLe16(p) | (MsiLe16(p + 2) << 16);
}

static inline void MsiCopy(void* dst, const void* src, size_t n)
{
    u8* d = (u8*)dst;
    const u8* s = (const u8*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

static inline void MsiZero(void* dst, size_t n)
{
    u8* d = (u8*)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = 0;
}

static inline u32 MsiLen(const char* s)
{
    u32 n = 0;
    while (s[n])
        ++n;
    return n;
}

static inline int MsiEq(const char* a, const char* b)
{
    while (*a && *a == *b)
        ++a, ++b;
    return *a == *b;
}

static inline char MsiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static inline int MsiEqNoCase(const char* a, const char* b)
{
    while (*a && MsiLower(*a) == MsiLower(*b))
        ++a, ++b;
    return MsiLower(*a) == MsiLower(*b);
}

/* Whether `s` starts with `prefix`, ASCII case ignored. */
static inline int MsiStartsNoCase(const char* s, const char* prefix)
{
    while (*prefix && MsiLower(*s) == MsiLower(*prefix))
        ++s, ++prefix;
    return *prefix == 0;
}

static inline int MsiHasChar(const char* s, char c)
{
    while (*s && *s != c)
        ++s;
    return *s != 0;
}

/* Append `n` bytes of `s` to the NUL-terminated buffer; 0 when it will not fit. */
static inline int MsiAppendN(char* dst, u32 cap, const char* s, u32 n)
{
    u32 len = MsiLen(dst);
    if (n >= cap || len >= cap - n)
        return 0;
    MsiCopy(dst + len, s, n);
    dst[len + n] = 0;
    return 1;
}

static inline int MsiAppend(char* dst, u32 cap, const char* s)
{
    return MsiAppendN(dst, cap, s, MsiLen(s));
}

static inline char* MsiDup(const char* s)
{
    const u32 n = MsiLen(s) + 1;
    char* d = (char*)MSI_ALLOC(n);
    if (d)
        MsiCopy(d, s, n);
    return d;
}

#endif /* DUETOS_MSI_UTIL_H */
