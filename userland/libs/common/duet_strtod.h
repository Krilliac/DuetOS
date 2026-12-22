#pragma once

/*
 * userland/libs/common/duet_strtod.h
 *
 * Decimal text to floating point, shared by ucrtbase (64 and 32 bit) and
 * msvcrt_32. Freestanding: no libc, no allocation. `range_error` may be NULL.
 */

static inline double duet_strtod(const char* s, char** endptr, int* range_error)
{
    const char* p = s;
    if (range_error)
        *range_error = 0;
    while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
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
    int any = 0;
    while (*p >= '0' && *p <= '9')
    {
        val = val * 10.0 + (double)(*p - '0');
        ++p;
        any = 1;
    }
    if (*p == '.')
    {
        ++p;
        double frac = 0.1;
        while (*p >= '0' && *p <= '9')
        {
            val += (double)(*p - '0') * frac;
            frac *= 0.1;
            ++p;
            any = 1;
        }
    }
    if (!any)
    {
        if (endptr)
            *endptr = (char*)s;
        return 0.0;
    }
    if (*p == 'e' || *p == 'E')
    {
        const char* ep = p + 1;
        int eneg = 0;
        if (*ep == '-')
        {
            eneg = 1;
            ++ep;
        }
        else if (*ep == '+')
            ++ep;
        int eval = 0;
        int eany = 0;
        while (*ep >= '0' && *ep <= '9')
        {
            if (eval < 400)
                eval = eval * 10 + (*ep - '0');
            ++ep;
            eany = 1;
        }
        if (eany)
        {
            p = ep;
            double acc = 1.0;
            for (int i = 0; i < eval; ++i)
                acc *= 10.0;
            if (eval > 0)
                val *= eneg ? 1.0 / acc : acc;
        }
    }
    if (endptr)
        *endptr = (char*)p;
    return neg ? -val : val;
}

static inline float duet_strtof(const char* s, char** endptr, int* range_error)
{
    return (float)duet_strtod(s, endptr, range_error);
}

static inline double duet_wcstod(const unsigned short* s, unsigned short** endptr, int* range_error)
{
    char narrow[128];
    int i = 0;
    while (s[i] && i + 1 < (int)sizeof(narrow))
    {
        narrow[i] = (s[i] < 0x80u) ? (char)s[i] : ' ';
        ++i;
    }
    narrow[i] = 0;
    char* nend = 0;
    const double r = duet_strtod(narrow, &nend, range_error);
    if (endptr)
        *endptr = (unsigned short*)(s + (nend ? nend - narrow : 0));
    return r;
}
