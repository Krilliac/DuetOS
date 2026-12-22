/*
 * userland/libs/user32/user32_wsprintf_core.h
 *
 * Freestanding restricted-printf engine shared by user32.dll
 * (wsprintfA/W, wvsprintfA/W — unbounded legacy contract) and
 * shlwapi.dll (wnsprintfA/W — bounded), and pinned by the hosted test
 * tests/host/test_kernel32_nls.cpp. One engine serves both character
 * widths so the format logic is never duplicated.
 *
 * Conversion set is the documented wsprintf subset: %d/%i %u %x %X %s/%S
 * %c/%C plus '%%', the '-' and '0' flags, a numeric field width and
 * precision, and the 'l'/'w'/'h' length modifiers (which choose the
 * character width of a string; integers are 32-bit either way). '*' and
 * floats are unsupported, exactly as on Windows.
 *
 * `cap` is the output buffer size in characters INCLUDING the
 * terminating NUL. The engine always NUL-terminates (cap >= 1) and
 * returns the count written excluding the NUL, or -1 if the output was
 * truncated / the arguments were invalid (the wnsprintf contract;
 * user32 passes a huge cap so its unbounded contract is unchanged).
 */
#pragma once

typedef __builtin_va_list duetos_valist;

static inline int duetos_uint_to_dec(unsigned int v, char* out)
{
    char rev[16];
    int n = 0;
    if (v == 0)
        rev[n++] = '0';
    while (v)
    {
        rev[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (int i = 0; i < n; ++i)
        out[i] = rev[n - 1 - i];
    return n;
}

static inline int duetos_int_to_dec(int v, char* out)
{
    if (v < 0)
    {
        out[0] = '-';
        unsigned int mag = (unsigned int)(-(v + 1)) + 1u; /* INT_MIN-safe */
        return 1 + duetos_uint_to_dec(mag, out + 1);
    }
    return duetos_uint_to_dec((unsigned int)v, out);
}

static inline int duetos_uint_to_hex(unsigned int v, char* out, int upper)
{
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char rev[16];
    int n = 0;
    if (v == 0)
        rev[n++] = '0';
    while (v)
    {
        rev[n++] = digits[v & 0xF];
        v >>= 4;
    }
    for (int i = 0; i < n; ++i)
        out[i] = rev[n - 1 - i];
    return n;
}

typedef struct
{
    void* out;
    int cap; /* characters, including the NUL */
    int wide;
    int pos;
    int trunc;
} DuetosWspf;

static inline void duetos_wspf_store(DuetosWspf* o, unsigned int ch)
{
    if (o->wide)
        ((unsigned short*)o->out)[o->pos] = (unsigned short)ch;
    else
        ((char*)o->out)[o->pos] = (char)ch;
}

/* Bounded emit: drops the character and latches `trunc` once the buffer
 * (minus NUL space) is full. */
static inline void duetos_wspf_put(DuetosWspf* o, unsigned int ch)
{
    if (o->pos >= o->cap - 1)
    {
        o->trunc = 1;
        return;
    }
    duetos_wspf_store(o, ch);
    ++o->pos;
}

static inline void duetos_wspf_fill(DuetosWspf* o, unsigned int ch, int count)
{
    /* Nothing more fits once it is full, however large the width is. */
    for (; count > 0 && !o->trunc; --count)
        duetos_wspf_put(o, ch);
}

/* Character `i` of a UTF-16 or byte string. */
static inline unsigned int duetos_wspf_at(const void* s, int i, int wide)
{
    return wide ? ((const unsigned short*)s)[i] : ((const unsigned char*)s)[i];
}

/* A width or precision; a number too large to matter stops growing. */
static inline int duetos_wspf_number(const void* fmt, int* i, int wide)
{
    int v = 0;
    for (;; ++*i)
    {
        const unsigned int c = duetos_wspf_at(fmt, *i, wide);
        if (c < '0' || c > '9')
            return v;
        if (v < 100000000)
            v = v * 10 + (int)(c - '0');
    }
}

static inline int duetos_wvsnprintf_any(void* out, int cap, const void* fmt, int wide, duetos_valist ap)
{
    if (out == 0 || fmt == 0 || cap < 1)
        return -1;
    DuetosWspf o = {out, cap, wide, 0, 0};
    for (int i = 0;; ++i)
    {
        unsigned int c = duetos_wspf_at(fmt, i, wide);
        if (c == 0)
            break;
        if (c != '%')
        {
            duetos_wspf_put(&o, c);
            continue;
        }
        c = duetos_wspf_at(fmt, ++i, wide);
        if (c == 0 || c == '%') /* a lone trailing '%' is emitted, too */
        {
            duetos_wspf_put(&o, '%');
            if (c == 0)
                break;
            continue;
        }
        int left = 0;
        int zero = 0;
        for (; c == '-' || c == '0'; c = duetos_wspf_at(fmt, ++i, wide))
        {
            left |= c == '-';
            zero |= c == '0';
        }
        const int width = duetos_wspf_number(fmt, &i, wide);
        int prec = -1;
        if (duetos_wspf_at(fmt, i, wide) == '.')
        {
            ++i;
            prec = duetos_wspf_number(fmt, &i, wide);
        }
        c = duetos_wspf_at(fmt, i, wide);
        unsigned int size = 0;
        if (c == 'l' || c == 'w' || c == 'h')
        {
            size = c;
            c = duetos_wspf_at(fmt, ++i, wide);
        }

        if (c == 's' || c == 'S')
        {
            /* 'l'/'w' is UTF-16, 'h' is narrow; without one %s has the
             * character width of the format and %S the other. */
            const void* s = __builtin_va_arg(ap, const void*);
            int s_wide = size ? size != 'h' : (c == 's') == (wide != 0);
            if (!s)
            {
                s = "(null)";
                s_wide = 0;
            }
            /* The precision bounds the reads too: the field need not be
             * NUL-terminated. */
            int len = 0;
            while ((prec < 0 || len < prec) && duetos_wspf_at(s, len, s_wide) != 0)
                ++len;
            if (!left)
                duetos_wspf_fill(&o, ' ', width - len);
            for (int k = 0; k < len; ++k)
            {
                const unsigned int ch = duetos_wspf_at(s, k, s_wide);
                duetos_wspf_put(&o, s_wide && !wide && ch > 0x7Fu ? '?' : ch);
            }
            if (left)
                duetos_wspf_fill(&o, ' ', width - len);
            continue;
        }
        if (c == 'c' || c == 'C')
        {
            const unsigned int ch = (unsigned int)__builtin_va_arg(ap, int);
            if (!left)
                duetos_wspf_fill(&o, ' ', width - 1);
            duetos_wspf_put(&o, ch);
            if (left)
                duetos_wspf_fill(&o, ' ', width - 1);
            continue;
        }

        char tmp[32];
        int n = 0;
        if (c == 'd' || c == 'i')
            n = duetos_int_to_dec(__builtin_va_arg(ap, int), tmp);
        else if (c == 'u')
            n = duetos_uint_to_dec(__builtin_va_arg(ap, unsigned int), tmp);
        else if (c == 'x' || c == 'X')
            n = duetos_uint_to_hex(__builtin_va_arg(ap, unsigned int), tmp, c == 'X');
        else
        {
            duetos_wspf_put(&o, '%');
            if (c == 0)
                break;
            duetos_wspf_put(&o, c);
            continue;
        }
        const int neg = tmp[0] == '-';
        int digits = n - neg;
        if (prec == 0 && digits == 1 && tmp[neg] == '0')
            digits = 0;
        const int zeros = prec > digits ? prec - digits : 0; /* least number of digits */
        const int pad = width - neg - zeros - digits;
        const int pad_zero = zero && !left && prec < 0;
        if (!left && !pad_zero)
            duetos_wspf_fill(&o, ' ', pad);
        if (neg)
            duetos_wspf_put(&o, '-');
        if (pad_zero)
            duetos_wspf_fill(&o, '0', pad);
        duetos_wspf_fill(&o, '0', zeros);
        for (int k = 0; k < digits; ++k)
            duetos_wspf_put(&o, (unsigned char)tmp[neg + k]);
        if (left)
            duetos_wspf_fill(&o, ' ', pad);
    }
    duetos_wspf_store(&o, 0);
    return o.trunc ? -1 : o.pos;
}

static inline int duetos_wvsnprintf_a(char* out, int cap, const char* fmt, duetos_valist ap)
{
    return duetos_wvsnprintf_any(out, cap, fmt, 0, ap);
}

static inline int duetos_wvsnprintf_w(unsigned short* out, int cap, const unsigned short* fmt, duetos_valist ap)
{
    return duetos_wvsnprintf_any(out, cap, fmt, 1, ap);
}
