#ifndef DUETOS_USERLAND_COMMON_DUET_MATH_IEEE754_H
#define DUETOS_USERLAND_COMMON_DUET_MATH_IEEE754_H

#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2))
#include <emmintrin.h>
#endif

/*
 * Freestanding IEEE-754 double-precision (and float wrapper) math library
 * shared across ucrtbase.dll (PE64), ucrtbase_32.dll / msvcrt_32.dll (PE32),
 * and host C++ unit tests.
 *
 * Pure C99/C++ compatible, zero libc/libm dependencies, deterministic
 * range reduction + minimax/Taylor polynomials targeting ~1e-14..1e-15
 * accuracy across the full IEEE-754 double domain.
 */

typedef union duet_m_f64_bits
{
    double d;
    unsigned long long u;
} duet_m_f64_bits;

typedef union duet_m_f32_bits
{
    float f;
    unsigned int u;
} duet_m_f32_bits;

static inline double duet_m_from_bits(unsigned long long u)
{
    duet_m_f64_bits b;
    b.u = u;
    return b.d;
}

static inline unsigned long long duet_m_to_bits(double d)
{
    duet_m_f64_bits b;
    b.d = d;
    return b.u;
}

static inline double duet_m_nan(void)
{
    return duet_m_from_bits(0x7FF8000000000000ULL);
}

static inline double duet_m_inf(void)
{
    return duet_m_from_bits(0x7FF0000000000000ULL);
}

static inline int duet_m_isnan(double x)
{
    unsigned long long a = duet_m_to_bits(x) & 0x7FFFFFFFFFFFFFFFULL;
    return a > 0x7FF0000000000000ULL;
}

static inline int duet_m_isinf(double x)
{
    unsigned long long a = duet_m_to_bits(x) & 0x7FFFFFFFFFFFFFFFULL;
    return a == 0x7FF0000000000000ULL;
}

static inline int duet_m_signbit(double x)
{
    return (int)((duet_m_to_bits(x) >> 63) & 1ULL);
}

static inline double duet_m_fabs(double x)
{
    return duet_m_from_bits(duet_m_to_bits(x) & 0x7FFFFFFFFFFFFFFFULL);
}

static inline double duet_m_copysign(double x, double y)
{
    unsigned long long ux = duet_m_to_bits(x) & 0x7FFFFFFFFFFFFFFFULL;
    unsigned long long uy = duet_m_to_bits(y) & 0x8000000000000000ULL;
    return duet_m_from_bits(ux | uy);
}

static inline double duet_m_floor(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
        return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0)
        return x;
    long long i = (long long)x;
    double d = (double)i;
    return (d > x) ? (d - 1.0) : d;
}

static inline double duet_m_ceil(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
        return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0)
        return x;
    long long i = (long long)x;
    double d = (double)i;
    return (d < x) ? (d + 1.0) : d;
}

static inline double duet_m_trunc(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
        return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0)
        return x;
    long long i = (long long)x;
    return duet_m_copysign((double)i, x);
}

static inline double duet_m_round(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
        return x;
    return (x >= 0.0) ? duet_m_floor(x + 0.5) : duet_m_ceil(x - 0.5);
}

static inline double duet_m_rint(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
        return x;
    double ax = duet_m_fabs(x);
    if (ax >= 4503599627370496.0)
        return x;
    double f = duet_m_floor(ax);
    double frac = ax - f;
    double r;
    if (frac > 0.5)
        r = f + 1.0;
    else if (frac < 0.5)
        r = f;
    else
        r = (((long long)f) & 1LL) ? (f + 1.0) : f;
    return duet_m_copysign(r, x);
}

static inline double duet_m_fmod(double x, double y)
{
    if (duet_m_isnan(x) || duet_m_isnan(y) || duet_m_isinf(x) || y == 0.0)
        return duet_m_nan();
    if (duet_m_isinf(y))
        return x;
    double ax = duet_m_fabs(x);
    double ay = duet_m_fabs(y);
    if (ax < ay)
        return x;
    /* Bit-exact binary long division on exponents so large |x/y| never overflows int64. */
    unsigned long long ux = duet_m_to_bits(ax);
    unsigned long long uy = duet_m_to_bits(ay);
    int ex = (int)((ux >> 52) & 0x7FFu);
    int ey = (int)((uy >> 52) & 0x7FFu);
    unsigned long long mx = ux & 0x000FFFFFFFFFFFFFULL;
    unsigned long long my = uy & 0x000FFFFFFFFFFFFFULL;
    if (ex == 0)
    {
        while ((mx & 0x0010000000000000ULL) == 0ULL)
        {
            mx <<= 1;
            --ex;
        }
        ++ex;
    }
    else
    {
        mx |= 0x0010000000000000ULL;
    }
    if (ey == 0)
    {
        while ((my & 0x0010000000000000ULL) == 0ULL)
        {
            my <<= 1;
            --ey;
        }
        ++ey;
    }
    else
    {
        my |= 0x0010000000000000ULL;
    }
    int n = ex - ey;
    while (n > 0)
    {
        if (mx >= my)
            mx -= my;
        mx <<= 1;
        --n;
    }
    if (mx >= my)
        mx -= my;
    if (mx == 0ULL)
        return duet_m_copysign(0.0, x);
    while ((mx & 0x0010000000000000ULL) == 0ULL)
    {
        mx <<= 1;
        --ey;
    }
    double res;
    if (ey > 0)
    {
        res = duet_m_from_bits(((unsigned long long)ey << 52) | (mx & 0x000FFFFFFFFFFFFFULL));
    }
    else
    {
        int shift = 1 - ey;
        res = (shift >= 53) ? 0.0 : duet_m_from_bits(mx >> shift);
    }
    return duet_m_copysign(res, x);
}

static inline double duet_m_frexp(double x, int* exp)
{
    unsigned long long u = duet_m_to_bits(x);
    unsigned long long abs_u = u & 0x7FFFFFFFFFFFFFFFULL;
    if (abs_u == 0ULL)
    {
        if (exp)
            *exp = 0;
        return x;
    }
    int e = (int)((abs_u >> 52) & 0x7FFu);
    if (e == 0x7FF)
    {
        if (exp)
            *exp = 0;
        return x;
    }
    if (e == 0)
    {
        u = duet_m_to_bits(x * 4503599627370496.0);
        e = (int)((u >> 52) & 0x7FFu) - 52;
    }
    if (exp)
        *exp = e - 1022;
    u = (u & 0x800FFFFFFFFFFFFFULL) | (1022ULL << 52);
    return duet_m_from_bits(u);
}

static inline double duet_m_ldexp(double x, int exp)
{
    if (x == 0.0 || duet_m_isnan(x) || duet_m_isinf(x) || exp == 0)
        return x;
    while (exp > 1023)
    {
        x *= 8.9884656743115795386465259539451e+307; /* 2^1023 */
        exp -= 1023;
        if (duet_m_isinf(x))
            return x;
    }
    while (exp < -1022)
    {
        x *= 2.2250738585072013830902327173324e-308; /* 2^-1022 */
        exp += 1022;
        if (x == 0.0)
            return x;
    }
    double scale = duet_m_from_bits((unsigned long long)(exp + 1023) << 52);
    return x * scale;
}

static inline double duet_m_sqrt(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x < 0.0)
        return duet_m_nan();
    if (x == 0.0 || duet_m_isinf(x))
        return x;
#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2))
    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(x)));
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__SSE2__))
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
#else
    int e = 0;
    double m = duet_m_frexp(x, &e);
    if (e & 1)
    {
        m *= 2.0;
        e -= 1;
    }
    double y = 0.5 * (m + 1.0);
    for (int i = 0; i < 6; ++i)
        y = 0.5 * (y + m / y);
    return duet_m_ldexp(y, e / 2);
#endif
}

/* MSVC <math.h> _dclass / _fdclass classification values */
static inline short duet_m_dclass(double x)
{
    unsigned long long u = duet_m_to_bits(x) & 0x7FFFFFFFFFFFFFFFULL;
    unsigned long long exp = (u >> 52) & 0x7FFULL;
    unsigned long long frac = u & 0x000FFFFFFFFFFFFFULL;
    if (exp == 0x7FFULL)
        return (frac != 0ULL) ? 2 /* FP_NAN */ : 1 /* FP_INFINITE */;
    if (exp == 0ULL)
        return (frac == 0ULL) ? 0 /* FP_ZERO */ : -2 /* FP_SUBNORMAL */;
    return -1; /* FP_NORMAL */
}

static inline short duet_m_fdclass(float x)
{
    duet_m_f32_bits b;
    b.f = x;
    unsigned int u = b.u & 0x7FFFFFFFu;
    unsigned int exp = (u >> 23) & 0xFFu;
    unsigned int frac = u & 0x007FFFFFu;
    if (exp == 0xFFu)
        return (frac != 0u) ? 2 : 1;
    if (exp == 0u)
        return (frac == 0u) ? 0 : -2;
    return -1;
}

static inline int duet_m_dsign(double x)
{
    return duet_m_signbit(x) ? 0x8000 : 0;
}

static inline int duet_m_fdsign(float x)
{
    duet_m_f32_bits b;
    b.f = x;
    return (b.u & 0x80000000u) ? 0x8000 : 0;
}

static inline double duet_m_exp(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x > 709.78271289338397)
        return duet_m_inf();
    if (x < -745.13321910194122)
        return 0.0;
    const double inv_ln2 = 1.44269504088896340736;
    const double ln2_hi = 6.93147180369123816490e-01;
    const double ln2_lo = 1.90821492927058770002e-10;
    int k = (int)duet_m_floor(x * inv_ln2 + 0.5);
    double r = (x - (double)k * ln2_hi) - (double)k * ln2_lo;
    /* Degree-13 Taylor series on |r| <= 0.3466 -> truncation error < 1e-17. */
    double p = 1.0 / 6227020800.0;
    p = p * r + 1.0 / 479001600.0;
    p = p * r + 1.0 / 39916800.0;
    p = p * r + 1.0 / 3628800.0;
    p = p * r + 1.0 / 362880.0;
    p = p * r + 1.0 / 40320.0;
    p = p * r + 1.0 / 5040.0;
    p = p * r + 1.0 / 720.0;
    p = p * r + 1.0 / 120.0;
    p = p * r + 1.0 / 24.0;
    p = p * r + 1.0 / 6.0;
    p = p * r + 0.5;
    p = p * r + 1.0;
    p = p * r + 1.0;
    return duet_m_ldexp(p, k);
}

static inline double duet_m_expm1(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x == 0.0)
        return x;
    if (duet_m_fabs(x) < 1e-4)
    {
        double r = x;
        return r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r / 720.0)))));
    }
    return duet_m_exp(x) - 1.0;
}

static inline double duet_m_exp2(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x > 1024.0)
        return duet_m_inf();
    if (x < -1075.0)
        return 0.0;
    if (duet_m_floor(x) == x && x >= -1022.0 && x <= 1023.0)
        return duet_m_ldexp(1.0, (int)x);
    return duet_m_exp(x * 0.69314718055994530942);
}

static inline double duet_m_log(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x < 0.0)
        return duet_m_nan();
    if (x == 0.0)
        return -duet_m_inf();
    if (duet_m_isinf(x))
        return x;
    if (x == 1.0)
        return 0.0;
    int e = 0;
    double m = duet_m_frexp(x, &e);
    if (m < 0.70710678118654752440)
    {
        m *= 2.0;
        --e;
    }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    /* Odd-power series up to t^19/19 on |t| <= 0.1716 -> error < 3e-16. */
    double s = 1.0 / 19.0;
    s = s * t2 + 1.0 / 17.0;
    s = s * t2 + 1.0 / 15.0;
    s = s * t2 + 1.0 / 13.0;
    s = s * t2 + 1.0 / 11.0;
    s = s * t2 + 1.0 / 9.0;
    s = s * t2 + 1.0 / 7.0;
    s = s * t2 + 1.0 / 5.0;
    s = s * t2 + 1.0 / 3.0;
    s = s * t2 + 1.0;
    double ln_m = 2.0 * t * s;
    const double ln2_hi = 6.93147180369123816490e-01;
    const double ln2_lo = 1.90821492927058770002e-10;
    return (double)e * ln2_hi + ((double)e * ln2_lo + ln_m);
}

static inline double duet_m_log1p(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x < -1.0)
        return duet_m_nan();
    if (x == -1.0)
        return -duet_m_inf();
    if (x == 0.0 || duet_m_isinf(x))
        return x;
    if (duet_m_fabs(x) < 1e-4)
    {
        double t = x / (2.0 + x);
        double t2 = t * t;
        return 2.0 * t * (1.0 + t2 * (1.0 / 3.0 + t2 * (1.0 / 5.0 + t2 * (1.0 / 7.0 + t2 / 9.0))));
    }
    return duet_m_log(1.0 + x);
}

static inline double duet_m_log2(double x)
{
    if (duet_m_isnan(x) || x < 0.0)
        return duet_m_nan();
    if (x == 0.0)
        return -duet_m_inf();
    if (duet_m_isinf(x))
        return x;
    int e = 0;
    double m = duet_m_frexp(x, &e);
    if (m == 0.5)
        return (double)(e - 1);
    return duet_m_log(x) * 1.44269504088896340736;
}

static inline double duet_m_log10(double x)
{
    if (duet_m_isnan(x) || x < 0.0)
        return duet_m_nan();
    if (x == 0.0)
        return -duet_m_inf();
    if (duet_m_isinf(x))
        return x;
    return duet_m_log(x) * 0.43429448190325182765;
}

static inline void duet_m_sincos_kernel(double x, double* out_sin, double* out_cos)
{
    if (duet_m_isnan(x) || duet_m_isinf(x))
    {
        double n = duet_m_nan();
        if (out_sin)
            *out_sin = n;
        if (out_cos)
            *out_cos = n;
        return;
    }
    const double two_pi = 6.28318530717958647693;
    const double inv_pio2 = 0.63661977236758134308;
    const double pio2_1 = 1.57079632673412561417e+00;
    const double pio2_2 = 6.07710050650619224932e-11;
    const double pio2_3 = 2.02226624879595063154e-21;

    double xr = x;
    if (duet_m_fabs(xr) > 1e7)
        xr = duet_m_fmod(xr, two_pi);
    long long q = (long long)duet_m_floor(xr * inv_pio2 + 0.5);
    double dq = (double)q;
    double r = ((xr - dq * pio2_1) - dq * pio2_2) - dq * pio2_3;
    double r2 = r * r;

    /* sin(r) degree 19, cos(r) degree 20 on |r| <= pi/4 -> exact to 53 bits. */
    double sp = -1.0 / 121645100408832000.0;
    sp = sp * r2 + 1.0 / 355687428096000.0;
    sp = sp * r2 - 1.0 / 1307674368000.0;
    sp = sp * r2 + 1.0 / 6227020800.0;
    sp = sp * r2 - 1.0 / 39916800.0;
    sp = sp * r2 + 1.0 / 362880.0;
    sp = sp * r2 - 1.0 / 5040.0;
    sp = sp * r2 + 1.0 / 120.0;
    sp = sp * r2 - 1.0 / 6.0;
    sp = r + r * r2 * sp;

    double cp = 1.0 / 2432902008176640000.0;
    cp = cp * r2 - 1.0 / 6402373705728000.0;
    cp = cp * r2 + 1.0 / 20922789888000.0;
    cp = cp * r2 - 1.0 / 87178291200.0;
    cp = cp * r2 + 1.0 / 479001600.0;
    cp = cp * r2 - 1.0 / 3628800.0;
    cp = cp * r2 + 1.0 / 40320.0;
    cp = cp * r2 - 1.0 / 720.0;
    cp = cp * r2 + 1.0 / 24.0;
    cp = cp * r2 - 0.5;
    cp = 1.0 + r2 * cp;

    int quad = (int)(q & 3LL);
    double s, c;
    if (quad == 0)
    {
        s = sp;
        c = cp;
    }
    else if (quad == 1)
    {
        s = cp;
        c = -sp;
    }
    else if (quad == 2)
    {
        s = -sp;
        c = -cp;
    }
    else
    {
        s = -cp;
        c = sp;
    }
    if (out_sin)
        *out_sin = s;
    if (out_cos)
        *out_cos = c;
}

static inline double duet_m_sin(double x)
{
    if (x == 0.0)
        return x;
    double s = 0.0;
    duet_m_sincos_kernel(x, &s, (double*)0);
    return s;
}

static inline double duet_m_cos(double x)
{
    if (x == 0.0)
        return 1.0;
    double c = 1.0;
    duet_m_sincos_kernel(x, (double*)0, &c);
    return c;
}

static inline double duet_m_tan(double x)
{
    if (x == 0.0)
        return x;
    double s = 0.0;
    double c = 1.0;
    duet_m_sincos_kernel(x, &s, &c);
    return s / c;
}

static inline double duet_m_atan(double x)
{
    const double pi_over_2 = 1.57079632679489661923;
    const double pi_over_6 = 0.52359877559829887308;
    const double sqrt3 = 1.73205080756887729353;
    const double tan_pi_12 = 0.26794919243112270647;
    if (duet_m_isnan(x))
        return x;
    if (x == 0.0)
        return x;
    int neg = duet_m_signbit(x);
    double ax = duet_m_fabs(x);
    if (duet_m_isinf(ax))
        return neg ? -pi_over_2 : pi_over_2;
    int inv = 0;
    int shift = 0;
    if (ax > 1.0)
    {
        ax = 1.0 / ax;
        inv = 1;
    }
    if (ax > tan_pi_12)
    {
        ax = (ax * sqrt3 - 1.0) / (sqrt3 + ax);
        shift = 1;
    }
    double t2 = ax * ax;
    /* Alternating odd series up to t^25/25 on |t| <= 0.268 -> error < 1.5e-17. */
    double p = 1.0 / 25.0;
    p = -p * t2 + 1.0 / 23.0;
    p = -p * t2 + 1.0 / 21.0;
    p = -p * t2 + 1.0 / 19.0;
    p = -p * t2 + 1.0 / 17.0;
    p = -p * t2 + 1.0 / 15.0;
    p = -p * t2 + 1.0 / 13.0;
    p = -p * t2 + 1.0 / 11.0;
    p = -p * t2 + 1.0 / 9.0;
    p = -p * t2 + 1.0 / 7.0;
    p = -p * t2 + 1.0 / 5.0;
    p = -p * t2 + 1.0 / 3.0;
    p = ax * (1.0 - t2 * p);
    if (shift)
        p += pi_over_6;
    if (inv)
        p = pi_over_2 - p;
    return neg ? -p : p;
}

static inline double duet_m_atan2(double y, double x)
{
    const double pi = 3.14159265358979323846;
    const double pi_over_2 = 1.57079632679489661923;
    const double pi_over_4 = 0.78539816339744830962;
    if (duet_m_isnan(x) || duet_m_isnan(y))
        return duet_m_nan();
    int sy = duet_m_signbit(y);
    int sx = duet_m_signbit(x);
    if (y == 0.0)
        return sx ? (sy ? -pi : pi) : y;
    if (x == 0.0)
        return sy ? -pi_over_2 : pi_over_2;
    if (duet_m_isinf(y) && duet_m_isinf(x))
    {
        double a = sx ? (3.0 * pi_over_4) : pi_over_4;
        return sy ? -a : a;
    }
    if (duet_m_isinf(y))
        return sy ? -pi_over_2 : pi_over_2;
    if (duet_m_isinf(x))
        return sx ? (sy ? -pi : pi) : (sy ? -0.0 : 0.0);
    double a = duet_m_atan(y / x);
    if (x < 0.0)
        return sy ? (a - pi) : (a + pi);
    return a;
}

static inline double duet_m_asin(double x)
{
    const double pi_over_2 = 1.57079632679489661923;
    if (duet_m_isnan(x) || x < -1.0 || x > 1.0)
        return duet_m_nan();
    if (x == 1.0)
        return pi_over_2;
    if (x == -1.0)
        return -pi_over_2;
    if (x == 0.0)
        return x;
    return duet_m_atan2(x, duet_m_sqrt((1.0 - x) * (1.0 + x)));
}

static inline double duet_m_acos(double x)
{
    const double pi = 3.14159265358979323846;
    if (duet_m_isnan(x) || x < -1.0 || x > 1.0)
        return duet_m_nan();
    if (x == 1.0)
        return 0.0;
    if (x == -1.0)
        return pi;
    return duet_m_atan2(duet_m_sqrt((1.0 - x) * (1.0 + x)), x);
}

static inline double duet_m_sinh(double x)
{
    if (duet_m_isnan(x) || x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    if (ax < 1e-4)
    {
        double x2 = x * x;
        return x * (1.0 + x2 * (1.0 / 6.0 + x2 / 120.0));
    }
    if (ax > 710.4758600739439)
        return duet_m_copysign(duet_m_inf(), x);
    if (ax > 709.0)
        return duet_m_copysign(duet_m_exp(ax - 0.69314718055994530942), x);
    double ep = duet_m_expm1(ax);
    double res = 0.5 * (ep + ep / (ep + 1.0));
    return duet_m_copysign(res, x);
}

static inline double duet_m_cosh(double x)
{
    if (duet_m_isnan(x))
        return x;
    double ax = duet_m_fabs(x);
    if (ax == 0.0)
        return 1.0;
    if (ax > 710.4758600739439)
        return duet_m_inf();
    if (ax > 709.0)
        return duet_m_exp(ax - 0.69314718055994530942);
    double e = duet_m_exp(ax);
    return 0.5 * (e + 1.0 / e);
}

static inline double duet_m_tanh(double x)
{
    if (duet_m_isnan(x) || x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    if (ax > 20.0)
        return duet_m_copysign(1.0, x);
    if (ax < 1e-4)
    {
        double x2 = x * x;
        return x * (1.0 - x2 * (1.0 / 3.0 - x2 * (2.0 / 15.0)));
    }
    double e2 = duet_m_expm1(2.0 * ax);
    return duet_m_copysign(e2 / (e2 + 2.0), x);
}

static inline double duet_m_asinh(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x) || x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    double res;
    if (ax > 1e8)
        res = duet_m_log(ax) + 0.69314718055994530942;
    else
        res = duet_m_log1p(ax + (ax * ax) / (1.0 + duet_m_sqrt(1.0 + ax * ax)));
    return duet_m_copysign(res, x);
}

static inline double duet_m_acosh(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x < 1.0)
        return duet_m_nan();
    if (duet_m_isinf(x))
        return x;
    if (x > 1e8)
        return duet_m_log(x) + 0.69314718055994530942;
    double t = x - 1.0;
    return duet_m_log1p(t + duet_m_sqrt(t * (x + 1.0)));
}

static inline double duet_m_atanh(double x)
{
    if (duet_m_isnan(x) || x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    if (ax > 1.0)
        return duet_m_nan();
    if (ax == 1.0)
        return duet_m_copysign(duet_m_inf(), x);
    return duet_m_copysign(0.5 * duet_m_log1p((2.0 * ax) / (1.0 - ax)), x);
}

static inline double duet_m_pow(double x, double y)
{
    if (y == 0.0 || x == 1.0)
        return 1.0;
    if (duet_m_isnan(x) || duet_m_isnan(y))
        return duet_m_nan();
    int y_is_int = 0;
    int y_is_odd = 0;
    if (!duet_m_isinf(y) && duet_m_floor(y) == y)
    {
        y_is_int = 1;
        if (duet_m_fabs(y) < 9007199254740992.0)
        {
            long long yi = (long long)y;
            y_is_odd = (int)(yi & 1LL);
        }
    }
    if (duet_m_isinf(y))
    {
        double ax = duet_m_fabs(x);
        if (ax == 1.0)
            return 1.0;
        if ((ax > 1.0 && y > 0.0) || (ax < 1.0 && y < 0.0))
            return duet_m_inf();
        return 0.0;
    }
    if (x == 0.0)
    {
        int neg_zero = duet_m_signbit(x);
        if (y < 0.0)
            return (neg_zero && y_is_odd) ? -duet_m_inf() : duet_m_inf();
        return (neg_zero && y_is_odd) ? -0.0 : 0.0;
    }
    if (duet_m_isinf(x))
    {
        if (x > 0.0)
            return (y > 0.0) ? duet_m_inf() : 0.0;
        if (y > 0.0)
            return y_is_odd ? -duet_m_inf() : duet_m_inf();
        return y_is_odd ? -0.0 : 0.0;
    }
    /* Fast exact exponentiation by squaring for small integer exponents. */
    if (y_is_int && duet_m_fabs(y) <= 1024.0)
    {
        long long n = (long long)y;
        int neg_exp = (n < 0);
        unsigned long long un = neg_exp ? (unsigned long long)(-n) : (unsigned long long)n;
        double base = x;
        double acc = 1.0;
        while (un > 0ULL)
        {
            if (un & 1ULL)
                acc *= base;
            un >>= 1;
            if (un > 0ULL)
                base *= base;
        }
        return neg_exp ? (1.0 / acc) : acc;
    }
    if (x < 0.0)
    {
        if (!y_is_int)
            return duet_m_nan();
        double mag = duet_m_exp(y * duet_m_log(-x));
        return y_is_odd ? -mag : mag;
    }
    return duet_m_exp(y * duet_m_log(x));
}

static inline double duet_m_hypot(double x, double y)
{
    if (duet_m_isinf(x) || duet_m_isinf(y))
        return duet_m_inf();
    if (duet_m_isnan(x) || duet_m_isnan(y))
        return duet_m_nan();
    double ax = duet_m_fabs(x);
    double ay = duet_m_fabs(y);
    if (ax < ay)
    {
        double t = ax;
        ax = ay;
        ay = t;
    }
    if (ax == 0.0)
        return 0.0;
    double r = ay / ax;
    return ax * duet_m_sqrt(1.0 + r * r);
}

static inline double duet_m_cbrt(double x)
{
    if (duet_m_isnan(x) || duet_m_isinf(x) || x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    int e = 0;
    double m = duet_m_frexp(ax, &e);
    int rem = e % 3;
    if (rem < 0)
        rem += 3;
    if (rem == 1)
    {
        m *= 2.0;
        e -= 1;
    }
    else if (rem == 2)
    {
        m *= 4.0;
        e -= 2;
    }
    /* Initial guess on m in [0.5, 4.0) refined by 5 Halley/Newton steps. */
    double y = 0.5 + 0.5 * m;
    for (int i = 0; i < 6; ++i)
    {
        double y3 = y * y * y;
        y = y * (y3 + 2.0 * m) / (2.0 * y3 + m);
    }
    return duet_m_copysign(duet_m_ldexp(y, e / 3), x);
}

static inline double duet_m_erf(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x == 0.0)
        return x;
    double ax = duet_m_fabs(x);
    if (ax >= 6.0)
        return duet_m_copysign(1.0, x);
    /* Maclaurin series for |x| < 2.2 (converges to < 1e-15 in ~42 terms);
     * continued fraction for erfc(|x|) when |x| >= 2.2 -> < 1e-15 accuracy. */
    const double two_over_sqrt_pi = 1.12837916709551257390;
    if (ax < 2.2)
    {
        double x2 = ax * ax;
        double term = ax;
        double sum = ax;
        for (int n = 1; n <= 60; ++n)
        {
            term *= -x2 / (double)n;
            double add = term / (double)(2 * n + 1);
            sum += add;
            if (duet_m_fabs(add) < 1e-17 * duet_m_fabs(sum))
                break;
        }
        return duet_m_copysign(two_over_sqrt_pi * sum, x);
    }
    /* Continued fraction for erfc(ax) = (exp(-ax^2) / sqrt(pi)) * CF:
     * CF = 1 / (ax + (1/2) / (ax + (2/2) / (ax + (3/2) / ...))) */
    double cf = ax;
    for (int n = 60; n >= 1; --n)
        cf = ax + (0.5 * (double)n) / cf;
    double erfc_val = (duet_m_exp(-ax * ax) * 0.56418958354775628695) / cf;
    return duet_m_copysign(1.0 - erfc_val, x);
}

static inline double duet_m_erfc(double x)
{
    if (duet_m_isnan(x))
        return x;
    if (x < -6.0)
        return 2.0;
    if (x > 27.3)
        return 0.0;
    if (x < 2.2)
        return 1.0 - duet_m_erf(x);
    double cf = x;
    for (int n = 60; n >= 1; --n)
        cf = x + (0.5 * (double)n) / cf;
    return (duet_m_exp(-x * x) * 0.56418958354775628695) / cf;
}

static inline double duet_m_fma(double x, double y, double z)
{
    if (duet_m_isnan(x) || duet_m_isnan(y) || duet_m_isnan(z))
        return duet_m_nan();
    if (duet_m_isinf(x) || duet_m_isinf(y) || duet_m_isinf(z))
        return x * y + z;
    /* Dekker/Veltkamp exact product split for normal finite inputs. */
    const double split = 134217729.0; /* 2^27 + 1 */
    double ax = duet_m_fabs(x);
    double ay = duet_m_fabs(y);
    if (ax > 1e150 || ay > 1e150 || ax < 1e-150 || ay < 1e-150)
        return x * y + z;
    double p = x * y;
    double cx = split * x;
    double xh = cx - (cx - x);
    double xl = x - xh;
    double cy = split * y;
    double yh = cy - (cy - y);
    double yl = y - yh;
    double err = ((xh * yh - p) + xh * yl + xl * yh) + xl * yl;
    double s = p + z;
    double bb = s - p;
    double se = (p - (s - bb)) + (z - bb);
    return s + (err + se);
}

static inline double duet_m_nextafter(double x, double y)
{
    if (duet_m_isnan(x) || duet_m_isnan(y))
        return x + y;
    if (x == y)
        return y;
    unsigned long long ux = duet_m_to_bits(x);
    if (x == 0.0)
        return duet_m_from_bits((y < 0.0 ? 0x8000000000000000ULL : 0ULL) | 1ULL);
    if ((x > 0.0) == (y > x))
        ++ux;
    else
        --ux;
    return duet_m_from_bits(ux);
}

#endif /* DUETOS_USERLAND_COMMON_DUET_MATH_IEEE754_H */
