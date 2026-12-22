#pragma once

/*
 * userland/libs/common/duet_strtod.h
 *
 * Decimal text to floating point, shared by ucrtbase (64 and 32 bit) and
 * msvcrt_32. Freestanding: no libc, no allocation, no 64-bit division (the
 * i386 DLLs have no compiler runtime). Results are correctly rounded, ties to
 * even. `range_error` (may be NULL) is set to 1 when a finite input overflows
 * to infinity or a non-zero one underflows to zero.
 *
 * The general path holds the digits as a big integer and long-divides it by
 * the power of ten, so there is one algorithm for every magnitude, denormals
 * included. It uses about 1.1 KiB of stack. Short decimals ("0.3", "1500")
 * take one multiply or divide of two exact doubles instead.
 *
 * GAP: hexadecimal floating text ("0x1p4") reads as 0 - add when a program
 * needs it.
 */

/* 10^801 * 10^325 plus the 55 quotient bits fits in 130 32-bit limbs. More
 * digits than this cannot change a double, only its tie, so the rest is
 * folded into one trailing non-zero digit. */
#define DUET_STRTOD_LIMBS 130
#define DUET_STRTOD_DIGITS 800

typedef struct
{
    int n; /* limbs in use; 0 is the value zero */
    unsigned limb[DUET_STRTOD_LIMBS];
} duet_bignum;

static inline void duet_big_muladd(duet_bignum* a, unsigned mul, unsigned add)
{
    unsigned long long carry = add;
    for (int i = 0; i < a->n; ++i)
    {
        carry += (unsigned long long)a->limb[i] * mul;
        a->limb[i] = (unsigned)carry;
        carry >>= 32;
    }
    if (carry != 0 && a->n < DUET_STRTOD_LIMBS)
        a->limb[a->n++] = (unsigned)carry;
}

static inline int duet_big_bits(const duet_bignum* a)
{
    if (a->n == 0)
        return 0;
    int bits = 0;
    for (unsigned top = a->limb[a->n - 1]; top != 0; top >>= 1)
        ++bits;
    return (a->n - 1) * 32 + bits;
}

static inline void duet_big_shl(duet_bignum* a, int shift)
{
    if (a->n == 0 || shift <= 0)
        return;
    const int words = shift / 32;
    const int bits = shift % 32;
    int n = a->n + words + 1;
    if (n > DUET_STRTOD_LIMBS)
        n = DUET_STRTOD_LIMBS;
    for (int i = n - 1; i >= 0; --i)
    {
        const int src = i - words;
        unsigned v = 0;
        if (src >= 0 && src < a->n)
            v = a->limb[src] << bits;
        if (bits != 0 && src - 1 >= 0 && src - 1 < a->n)
            v |= a->limb[src - 1] >> (32 - bits);
        a->limb[i] = v;
    }
    while (n > 0 && a->limb[n - 1] == 0)
        --n;
    a->n = n;
}

static inline void duet_big_shr1(duet_bignum* a)
{
    for (int i = 0; i < a->n; ++i)
    {
        a->limb[i] >>= 1;
        if (i + 1 < a->n)
            a->limb[i] |= a->limb[i + 1] << 31;
    }
    if (a->n > 0 && a->limb[a->n - 1] == 0)
        --a->n;
}

static inline int duet_big_less(const duet_bignum* a, const duet_bignum* b)
{
    if (a->n != b->n)
        return a->n < b->n;
    for (int i = a->n - 1; i >= 0; --i)
    {
        if (a->limb[i] != b->limb[i])
            return a->limb[i] < b->limb[i];
    }
    return 0;
}

/* a -= b, with a >= b. */
static inline void duet_big_sub(duet_bignum* a, const duet_bignum* b)
{
    unsigned borrow = 0;
    for (int i = 0; i < a->n; ++i)
    {
        const unsigned long long take = (unsigned long long)(i < b->n ? b->limb[i] : 0u) + borrow;
        borrow = (unsigned long long)a->limb[i] < take ? 1u : 0u;
        a->limb[i] = (unsigned)((unsigned long long)a->limb[i] - take);
    }
    while (a->n > 0 && a->limb[a->n - 1] == 0)
        --a->n;
}

/* The IEEE bit pattern (sign clear) nearest to num * 10^exp10, for a format
 * with `precision` significand bits and largest exponent `max_exp`. `num` is
 * non-zero, at most DUET_STRTOD_DIGITS + 1 digits, and |num * 10^exp10| is
 * already known to lie near the format's range. */
static inline unsigned long long duet_big_round(duet_bignum* num, int exp10, int precision, int max_exp, int* range)
{
    duet_bignum den;
    den.n = 1;
    den.limb[0] = 1;
    for (int i = 0; i < exp10; ++i)
        duet_big_muladd(num, 10, 0);
    for (int i = 0; i < -exp10; ++i)
        duet_big_muladd(&den, 10, 0);

    /* Scale so the quotient num/den has 54 or 55 bits. */
    const int shift = 54 - (duet_big_bits(num) - duet_big_bits(&den));
    if (shift >= 0)
        duet_big_shl(num, shift);
    else
        duet_big_shl(&den, -shift);

    unsigned long long q = 0;
    duet_big_shl(&den, 54);
    for (int i = 54; i >= 0; --i)
    {
        if (!duet_big_less(num, &den))
        {
            duet_big_sub(num, &den);
            q |= 1ULL << i;
        }
        duet_big_shr1(&den);
    }
    const int sticky = num->n != 0;

    int msb = 63;
    while (((q >> msb) & 1ULL) == 0)
        --msb;
    int exp2 = msb - shift; /* exponent of the value's leading bit */
    const int min_exp = 1 - max_exp;
    const unsigned long long inf = (unsigned long long)(2 * max_exp + 1) << (precision - 1);
    if (exp2 > max_exp)
    {
        *range = 1;
        return inf;
    }
    /* Denormals have fewer significand bits. */
    const int keep = exp2 >= min_exp ? precision : precision - (min_exp - exp2);
    if (keep < 0)
    {
        *range = 1;
        return 0;
    }
    const int drop = msb + 1 - keep; /* 1 .. 55 */
    unsigned long long m = q >> drop;
    const int half = (int)((q >> (drop - 1)) & 1ULL);
    const int rest = sticky || (q & ((1ULL << (drop - 1)) - 1ULL)) != 0;
    if (half && (rest || (m & 1ULL)))
        ++m;
    if (exp2 < min_exp)
    {
        /* A denormal's bits are its significand; rounding up into the
         * smallest normal gives the right pattern too. */
        if (m == 0)
            *range = 1;
        return m;
    }
    if (m >> precision)
    {
        m >>= 1;
        ++exp2;
        if (exp2 > max_exp)
        {
            *range = 1;
            return inf;
        }
    }
    return ((unsigned long long)(exp2 + max_exp) << (precision - 1)) | (m & ((1ULL << (precision - 1)) - 1ULL));
}

/* Character `i` of a narrow or UTF-16 string; anything outside ASCII ends
 * the subject sequence. */
static inline char duet_strtod_at(const void* s, int wide, int i)
{
    if (!wide)
        return ((const char*)s)[i];
    const unsigned short c = ((const unsigned short*)s)[i];
    return c < 0x80u ? (char)c : (char)1;
}

/* 1 when `word` (lower case) starts at s[i], ignoring ASCII case. */
static inline int duet_strtod_word(const void* s, int wide, int i, const char* word)
{
    for (; *word; ++word, ++i)
    {
        if ((duet_strtod_at(s, wide, i) | 0x20) != *word)
            return 0;
    }
    return 1;
}

/* A number of at most 15 digits and a power of ten up to 10^22 are both exact
 * doubles, so one IEEE operation on them rounds correctly. Only where double
 * arithmetic is evaluated in double precision: x87 (i386 without SSE2) would
 * round twice. clang reports method 0 for SSE without SSE2 as well, hence the
 * second test. */
#if defined(__FLT_EVAL_METHOD__) && __FLT_EVAL_METHOD__ == 0 && (!defined(__i386__) || defined(__SSE2_MATH__))
#define DUET_STRTOD_HAS_EXACT_PATH 1
static inline unsigned long long duet_strtod_exact(const duet_bignum* num, int exp10)
{
    static const double pow10[23] = {1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
                                     1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22};
    /* 32-bit halves: no 64-bit conversion helper on i386. */
    double value = (double)num->limb[0];
    if (num->n > 1)
        value += (double)num->limb[1] * 4294967296.0;
    value = exp10 < 0 ? value / pow10[-exp10] : value * pow10[exp10];
    unsigned long long bits;
    __builtin_memcpy(&bits, &value, sizeof(bits));
    return bits;
}
#endif

/* Parse the subject sequence of C17 7.22.1.3 and return the IEEE bit pattern.
 * `*consumed` is the number of characters used, 0 when nothing converts. */
static inline unsigned long long duet_strtod_bits(const void* s, int wide, int precision, int max_exp, int* consumed,
                                                  int* range_error)
{
    const unsigned long long sign_bit = precision == 53 ? 1ULL << 63 : 1ULL << 31;
    const unsigned long long inf = (unsigned long long)(2 * max_exp + 1) << (precision - 1);
    int range = 0;
    int i = 0;
    *consumed = 0;
    if (range_error)
        *range_error = 0;

    while (duet_strtod_at(s, wide, i) == ' ' ||
           (duet_strtod_at(s, wide, i) >= '\t' && duet_strtod_at(s, wide, i) <= '\r'))
        ++i;
    unsigned long long sign = 0;
    if (duet_strtod_at(s, wide, i) == '-' || duet_strtod_at(s, wide, i) == '+')
    {
        sign = duet_strtod_at(s, wide, i) == '-' ? sign_bit : 0;
        ++i;
    }

    if (duet_strtod_word(s, wide, i, "inf"))
    {
        *consumed = i + (duet_strtod_word(s, wide, i, "infinity") ? 8 : 3);
        return sign | inf;
    }
    if (duet_strtod_word(s, wide, i, "nan"))
    {
        i += 3;
        if (duet_strtod_at(s, wide, i) == '(')
        {
            int j = i + 1;
            for (;;)
            {
                const char c = duet_strtod_at(s, wide, j);
                if (!((c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') || c == '_'))
                    break;
                ++j;
            }
            if (duet_strtod_at(s, wide, j) == ')')
                i = j + 1;
        }
        *consumed = i;
        return sign | inf | (1ULL << (precision - 2)); /* quiet NaN */
    }

    duet_bignum num;
    num.n = 0;
    int any = 0;
    int point = 0;
    int digits = 0;      /* significant digits held in num */
    int tail = 0;        /* a dropped digit was non-zero */
    long long exp10 = 0; /* value = num * 10^exp10 */
    for (;; ++i)
    {
        const char c = duet_strtod_at(s, wide, i);
        if (c == '.' && !point)
        {
            point = 1;
            continue;
        }
        if (c < '0' || c > '9')
            break;
        any = 1;
        if (point)
            --exp10;
        if (digits == 0 && c == '0')
            continue;
        if (digits < DUET_STRTOD_DIGITS)
        {
            duet_big_muladd(&num, 10, (unsigned)(c - '0'));
            ++digits;
        }
        else
        {
            tail |= c != '0';
            ++exp10;
        }
    }
    if (!any)
        return 0;

    /* The exponent belongs to the sequence only when a digit follows. */
    if ((duet_strtod_at(s, wide, i) | 0x20) == 'e')
    {
        int j = i + 1;
        int eneg = 0;
        if (duet_strtod_at(s, wide, j) == '-' || duet_strtod_at(s, wide, j) == '+')
        {
            eneg = duet_strtod_at(s, wide, j) == '-';
            ++j;
        }
        long long e = 0;
        int edigits = 0;
        for (;; ++j)
        {
            const char c = duet_strtod_at(s, wide, j);
            if (c < '0' || c > '9')
                break;
            if (e < 1000000000LL) /* far past any finite result */
                e = e * 10 + (c - '0');
            edigits = 1;
        }
        if (edigits)
        {
            exp10 += eneg ? -e : e;
            i = j;
        }
    }
    *consumed = i;
    if (digits == 0)
        return sign;
    if (tail)
    {
        duet_big_muladd(&num, 10, 1);
        ++digits;
        --exp10;
    }

    unsigned long long bits = 0;
    if (digits + exp10 > 310)
    {
        bits = inf;
        range = 1;
    }
    else if (digits + exp10 < -325)
        range = 1;
#ifdef DUET_STRTOD_HAS_EXACT_PATH
    /* Not for float: rounding to double first would round twice. */
    else if (precision == 53 && digits <= 15 && exp10 >= -22 && exp10 <= 22)
        bits = duet_strtod_exact(&num, (int)exp10);
#endif
    else
        bits = duet_big_round(&num, (int)exp10, precision, max_exp, &range);
    if (range_error)
        *range_error = range;
    return sign | bits;
}

static inline double duet_strtod_value(const void* s, int wide, int* consumed, int* range_error)
{
    const unsigned long long bits = duet_strtod_bits(s, wide, 53, 1023, consumed, range_error);
    double value;
    __builtin_memcpy(&value, &bits, sizeof(value));
    return value;
}

static inline double duet_strtod(const char* s, char** endptr, int* range_error)
{
    int consumed = 0;
    const double value = duet_strtod_value(s, 0, &consumed, range_error);
    if (endptr)
        *endptr = (char*)s + consumed;
    return value;
}

static inline double duet_wcstod(const unsigned short* s, unsigned short** endptr, int* range_error)
{
    int consumed = 0;
    const double value = duet_strtod_value(s, 1, &consumed, range_error);
    if (endptr)
        *endptr = (unsigned short*)s + consumed;
    return value;
}

/* Rounded once, straight to float: going through double rounds twice. */
static inline float duet_strtof(const char* s, char** endptr, int* range_error)
{
    int consumed = 0;
    const unsigned bits = (unsigned)duet_strtod_bits(s, 0, 24, 127, &consumed, range_error);
    float value;
    __builtin_memcpy(&value, &bits, sizeof(value));
    if (endptr)
        *endptr = (char*)s + consumed;
    return value;
}
