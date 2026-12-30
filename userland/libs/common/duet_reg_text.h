/*
 * userland/libs/common/duet_reg_text.h
 *
 * Registry text. The kernel stores the bytes of a value as they come; the DLLs
 * agree that REG_SZ, REG_EXPAND_SZ and REG_MULTI_SZ are UTF-8 there. An A
 * function exchanges Windows-1252 with its caller (GetACP() == 1252), a W or Nt
 * function UTF-16, and sizes are always in the caller's encoding. Shared by
 * advapi32 and ntdll, 32 and 64 bit, so that all of them read each other.
 *
 * Nothing is lost on the way in: a lone surrogate is stored as its three-byte
 * form, and the five bytes that 1252 leaves undefined as U+0081 and so on. On
 * the way out a byte that is no UTF-8 reads as its 1252 character, and an A
 * caller gets '?' for what 1252 does not have.
 */

#ifndef DUETOS_COMMON_DUET_REG_TEXT_H
#define DUETOS_COMMON_DUET_REG_TEXT_H

/* The largest value the kernel keeps (kSidecarDataMax in registry.h). */
#define DUET_REG_STORE_MAX 768u
/* The same value in UTF-16: a stored byte makes at most one unit. */
#define DUET_REG_WIDE_MAX (DUET_REG_STORE_MAX * 2u)

static inline int duet_reg_is_text(unsigned type)
{
    return type == 1u /* REG_SZ */ || type == 2u /* REG_EXPAND_SZ */ || type == 7u /* REG_MULTI_SZ */;
}

/* Windows-1252, 0x80..0x9F. */
static inline unsigned duet_reg_from_1252(unsigned char b)
{
    static const unsigned short kHigh[32] = {
        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
    };
    return (b >= 0x80u && b < 0xA0u) ? kHigh[b - 0x80u] : b;
}

static inline unsigned char duet_reg_to_1252(unsigned c)
{
    if (c < 0x80u || (c >= 0xA0u && c <= 0xFFu))
        return (unsigned char)c;
    for (unsigned b = 0x80u; b < 0xA0u; ++b)
        if (duet_reg_from_1252((unsigned char)b) == c)
            return (unsigned char)b;
    return (unsigned char)'?';
}

/* Append `c` as UTF-8 at dst[*pos] as far as `cap` allows; *pos counts on. */
static inline void duet_reg_put_utf8(unsigned c, unsigned char* dst, unsigned cap, unsigned* pos)
{
    unsigned char b[4];
    unsigned n = 0;
    if (c < 0x80u)
        b[n++] = (unsigned char)c;
    else
    {
        if (c < 0x800u)
            b[n++] = (unsigned char)(0xC0u | (c >> 6));
        else
        {
            if (c < 0x10000u)
                b[n++] = (unsigned char)(0xE0u | (c >> 12));
            else
            {
                b[n++] = (unsigned char)(0xF0u | (c >> 18));
                b[n++] = (unsigned char)(0x80u | ((c >> 12) & 0x3Fu));
            }
            b[n++] = (unsigned char)(0x80u | ((c >> 6) & 0x3Fu));
        }
        b[n++] = (unsigned char)(0x80u | (c & 0x3Fu));
    }
    for (unsigned i = 0; i < n; ++i, ++*pos)
        if (*pos < cap)
            dst[*pos] = b[i];
}

/* The character at p[*pos], *pos < n. */
static inline unsigned duet_reg_get_utf8(const unsigned char* p, unsigned n, unsigned* pos)
{
    const unsigned char lead = p[(*pos)++];
    const unsigned more = lead < 0xC2u ? 0u : lead < 0xE0u ? 1u : lead < 0xF0u ? 2u : lead < 0xF5u ? 3u : 0u;
    if (lead < 0x80u)
        return lead;
    if (more == 0u || n - *pos < more)
        return duet_reg_from_1252(lead);
    unsigned c = lead & (0x3Fu >> more);
    for (unsigned i = 0; i < more; ++i)
    {
        const unsigned char b = p[*pos + i];
        if ((b & 0xC0u) != 0x80u)
            return duet_reg_from_1252(lead);
        c = (c << 6) | (b & 0x3Fu);
    }
    if ((more == 2u && c < 0x800u) || (more == 3u && (c < 0x10000u || c > 0x10FFFFu)))
        return duet_reg_from_1252(lead);
    *pos += more;
    return c;
}

static inline void duet_reg_put_unit(unsigned unit, int wide, unsigned char* dst, unsigned cap, unsigned* pos)
{
    if (*pos < cap)
        dst[*pos] = (unsigned char)(wide ? unit & 0xFFu : duet_reg_to_1252(unit));
    ++*pos;
    if (!wide)
        return;
    if (*pos < cap)
        dst[*pos] = (unsigned char)(unit >> 8);
    ++*pos;
}

/* What the caller gave (`data`, `cb` bytes) as it is stored, into out[0..cap).
 * Returns the stored size; above `cap` the value does not fit. Half a UTF-16
 * unit at the end is dropped. `data` may be null only when cb is 0. */
static inline unsigned duet_reg_to_store(unsigned type, const void* data, unsigned cb, int wide, unsigned char* out,
                                         unsigned cap)
{
    const unsigned char* src = (const unsigned char*)data;
    unsigned pos = 0;
    if (!duet_reg_is_text(type))
    {
        for (; pos < cb && pos < cap; ++pos)
            out[pos] = src[pos];
        return cb;
    }
    const unsigned step = wide ? 2u : 1u;
    for (unsigned i = 0; cb - i >= step && pos <= cap; i += step)
    {
        unsigned c = wide ? (unsigned)src[i] | ((unsigned)src[i + 1u] << 8) : duet_reg_from_1252(src[i]);
        if (wide && c >= 0xD800u && c < 0xDC00u && cb - i >= 4u)
        {
            const unsigned low = (unsigned)src[i + 2u] | ((unsigned)src[i + 3u] << 8);
            if (low >= 0xDC00u && low < 0xE000u)
            {
                c = 0x10000u + ((c - 0xD800u) << 10) + (low - 0xDC00u);
                i += 2u;
            }
        }
        duet_reg_put_utf8(c, out, cap, &pos);
    }
    return pos;
}

/* A stored value as the caller sees it. Returns the size in the caller's
 * encoding; `dst` (may be null) is written only when all of it fits in `cap`. */
static inline unsigned duet_reg_from_store(unsigned type, const unsigned char* stored, unsigned size, int wide,
                                           void* dst, unsigned cap)
{
    unsigned char* out = (unsigned char*)dst;
    unsigned need = size;
    for (unsigned pass = 0; pass < 2u; ++pass)
    {
        const unsigned room = pass ? cap : 0u;
        unsigned pos = 0;
        if (pass && (!out || need > cap))
            break;
        if (!duet_reg_is_text(type))
        {
            for (; pos < size && pass; ++pos)
                out[pos] = stored[pos];
            continue;
        }
        for (unsigned i = 0; i < size;)
        {
            const unsigned c = duet_reg_get_utf8(stored, size, &i);
            if (c >= 0x10000u)
            {
                duet_reg_put_unit(0xD800u + ((c - 0x10000u) >> 10), wide, out, room, &pos);
                duet_reg_put_unit(0xDC00u + ((c - 0x10000u) & 0x3FFu), wide, out, room, &pos);
            }
            else
                duet_reg_put_unit(c, wide, out, room, &pos);
        }
        need = pos;
    }
    return need;
}

#endif /* DUETOS_COMMON_DUET_REG_TEXT_H */
