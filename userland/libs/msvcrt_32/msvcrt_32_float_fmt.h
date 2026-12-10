/*
 * userland/libs/msvcrt_32/msvcrt_32_float_fmt.h
 *
 * Pure freestanding IEEE-754 double formatter (%f/%F, %e/%E, %g/%G)
 * using ONLY 32-bit integer arithmetic over 16-bit fixed-point limbs.
 *
 * Why pure integer limbs: freestanding i386 DLLs compiled with -nostdlib
 * cannot link compiler-rt helpers (__ftol2, __aulldiv, __aullrem). By
 * unpacking the IEEE-754 bit pattern into two u32 words and scaling a
 * 128-bit (8x u16) fixed-point significand with pure u32 *10 / /10 /
 * <<1 / >>1 steps, every double (including subnormals, negative zero,
 * huge/tiny exponents, NaN, and Inf) formats accurately with zero
 * runtime library dependencies.
 */
#ifndef DUETOS_MSVCRT32_FLOAT_FMT_H
#define DUETOS_MSVCRT32_FLOAT_FMT_H

typedef struct
{
    unsigned short limb[8]; /* little-endian 128-bit value: limb[7]>>8 is integer byte [0..255],
                             * low 120 bits are fractional part (1.0 == 1 << 120). */
} Msvcrt32Fp128;

static inline unsigned int msvcrt32_fp_int_part(const Msvcrt32Fp128* v)
{
    return (unsigned int)(v->limb[7] >> 8);
}

static inline void msvcrt32_fp_clear_int_part(Msvcrt32Fp128* v)
{
    v->limb[7] = (unsigned short)(v->limb[7] & 0x00FFu);
}

static inline int msvcrt32_fp_is_zero(const Msvcrt32Fp128* v)
{
    unsigned int acc = 0u;
    for (int i = 0; i < 8; ++i)
        acc |= (unsigned int)v->limb[i];
    return acc == 0u;
}

static inline void msvcrt32_fp_shl1(Msvcrt32Fp128* v)
{
    unsigned int carry = 0u;
    for (int i = 0; i < 8; ++i)
    {
        unsigned int cur = ((unsigned int)v->limb[i] << 1) | carry;
        v->limb[i] = (unsigned short)(cur & 0xFFFFu);
        carry = cur >> 16;
    }
}

static inline void msvcrt32_fp_shr1(Msvcrt32Fp128* v)
{
    unsigned int carry = 0u;
    for (int i = 7; i >= 0; --i)
    {
        unsigned int cur = (unsigned int)v->limb[i] | (carry << 16);
        v->limb[i] = (unsigned short)(cur >> 1);
        carry = cur & 1u;
    }
}

static inline void msvcrt32_fp_mul10(Msvcrt32Fp128* v)
{
    unsigned int carry = 0u;
    for (int i = 0; i < 8; ++i)
    {
        unsigned int cur = (unsigned int)v->limb[i] * 10u + carry;
        v->limb[i] = (unsigned short)(cur & 0xFFFFu);
        carry = cur >> 16;
    }
}

static inline void msvcrt32_fp_div10(Msvcrt32Fp128* v)
{
    unsigned int rem = 0u;
    for (int i = 7; i >= 0; --i)
    {
        unsigned int cur = (rem << 16) | (unsigned int)v->limb[i];
        v->limb[i] = (unsigned short)(cur / 10u);
        rem = cur % 10u;
    }
}

/* Format an IEEE-754 double `val` for specifier `spec` ('f','F','e','E','g','G')
 * with `prec` digits (`prec < 0` => default 6), `alt_form` ('#'), `force_sign` ('+'),
 * `space_sign` (' '). Writes ASCII (NUL-terminated) into `out[0..cap)` and returns
 * the number of characters written (excluding NUL). */
static inline unsigned int msvcrt32_format_double(double val, char spec, int prec, int alt_form, int force_sign,
                                                  int space_sign, char* out, unsigned int cap)
{
    if (out == (char*)0 || cap < 2u)
        return 0u;

    union
    {
        double d;
        unsigned int w[2];
    } u;
    u.d = val;
    const unsigned int lo = u.w[0];
    const unsigned int hi = u.w[1];

    const int neg = (int)(hi >> 31);
    const unsigned int raw_exp = (hi >> 20) & 0x7FFu;
    const unsigned int frac_hi = hi & 0x000FFFFFu;
    const int upper = (spec == 'F' || spec == 'E' || spec == 'G');
    const char lower_spec = upper ? (char)(spec + ('a' - 'A')) : spec;

    unsigned int pos = 0u;
#define M32_F_EMIT(ch)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if (pos + 1u < cap)                                                                                            \
            out[pos++] = (ch);                                                                                         \
    } while (0)

    /* Special values: Inf / NaN. */
    if (raw_exp == 0x7FFu)
    {
        if (frac_hi != 0u || lo != 0u)
        {
            const char* s = upper ? "NAN" : "nan";
            for (int i = 0; s[i]; ++i)
                M32_F_EMIT(s[i]);
        }
        else
        {
            if (neg)
                M32_F_EMIT('-');
            else if (force_sign)
                M32_F_EMIT('+');
            else if (space_sign)
                M32_F_EMIT(' ');
            const char* s = upper ? "INF" : "inf";
            for (int i = 0; s[i]; ++i)
                M32_F_EMIT(s[i]);
        }
        out[pos] = '\0';
        return pos;
    }

    if (prec < 0)
        prec = 6;
    if (prec > 18)
        prec = 18;

    if (neg)
        M32_F_EMIT('-');
    else if (force_sign)
        M32_F_EMIT('+');
    else if (space_sign)
        M32_F_EMIT(' ');

    /* Exact zero (preserves -0.0 sign emitted above). */
    if (raw_exp == 0u && frac_hi == 0u && lo == 0u)
    {
        if (lower_spec == 'g')
        {
            M32_F_EMIT('0');
            if (alt_form)
            {
                const int sig = (prec > 0) ? prec : 1;
                M32_F_EMIT('.');
                for (int i = 1; i < sig; ++i)
                    M32_F_EMIT('0');
            }
        }
        else if (lower_spec == 'e')
        {
            M32_F_EMIT('0');
            if (prec > 0 || alt_form)
            {
                M32_F_EMIT('.');
                for (int i = 0; i < prec; ++i)
                    M32_F_EMIT('0');
            }
            M32_F_EMIT(upper ? 'E' : 'e');
            M32_F_EMIT('+');
            M32_F_EMIT('0');
            M32_F_EMIT('0');
        }
        else
        {
            M32_F_EMIT('0');
            if (prec > 0 || alt_form)
            {
                M32_F_EMIT('.');
                for (int i = 0; i < prec; ++i)
                    M32_F_EMIT('0');
            }
        }
        out[pos] = '\0';
        return pos;
    }

    /* Load 53-bit significand into Msvcrt32Fp128 with bit 52 aligned at bit 120.
     * Bit 120 is bit 8 of limb[7] (i.e. value 1.0 == 0x0100 in limb[7]).
     * Shift left by (120 - 52) = 68 bits -> 4 limbs (64 bits) + 4 bits. */
    unsigned int m_hi = frac_hi;
    unsigned int m_lo = lo;
    int e2;
    if (raw_exp == 0u)
    {
        /* Subnormal: normalize so bit 20 of m_hi is set. */
        e2 = -1022;
        while ((m_hi & 0x00100000u) == 0u)
        {
            m_hi = (m_hi << 1) | (m_lo >> 31);
            m_lo <<= 1;
            --e2;
        }
    }
    else
    {
        m_hi |= 0x00100000u;
        e2 = (int)raw_exp - 1023;
    }

    Msvcrt32Fp128 fp;
    for (int i = 0; i < 8; ++i)
        fp.limb[i] = 0u;
    /* Place (m_hi:m_lo) << 4 into limbs [4..7]. */
    fp.limb[4] = (unsigned short)((m_lo << 4) & 0xFFFFu);
    fp.limb[5] = (unsigned short)((m_lo >> 12) & 0xFFFFu);
    fp.limb[6] = (unsigned short)(((m_lo >> 28) | (m_hi << 4)) & 0xFFFFu);
    fp.limb[7] = (unsigned short)((m_hi >> 12) & 0xFFFFu);

    /* Scale binary exponent e2 to 0 while keeping fp normalized in [1, 10). */
    int e10 = 0;
    while (e2 > 0)
    {
        msvcrt32_fp_shl1(&fp);
        --e2;
        if (msvcrt32_fp_int_part(&fp) >= 10u)
        {
            msvcrt32_fp_div10(&fp);
            ++e10;
        }
    }
    while (e2 < 0)
    {
        if (msvcrt32_fp_int_part(&fp) < 2u)
        {
            msvcrt32_fp_mul10(&fp);
            --e10;
        }
        msvcrt32_fp_shr1(&fp);
        ++e2;
    }
    while (msvcrt32_fp_int_part(&fp) >= 10u)
    {
        msvcrt32_fp_div10(&fp);
        ++e10;
    }
    while (msvcrt32_fp_int_part(&fp) == 0u && !msvcrt32_fp_is_zero(&fp))
    {
        msvcrt32_fp_mul10(&fp);
        --e10;
    }

    /* Determine how many significant decimal digits we need before rounding. */
    int sig_digits;
    if (lower_spec == 'e')
    {
        sig_digits = prec + 1;
    }
    else if (lower_spec == 'g')
    {
        sig_digits = (prec == 0) ? 1 : prec;
    }
    else
    {
        /* %f: integer digits = max(1, e10 + 1), plus `prec` fractional digits. */
        if (e10 + 1 + prec <= 0)
            sig_digits = 0;
        else
            sig_digits = e10 + 1 + prec;
        if (sig_digits > 24)
            sig_digits = 24;
    }

    /* Extract `sig_digits + 1` digits (the extra digit drives rounding). */
    char digits[32];
    const int extract = sig_digits + 1;
    for (int i = 0; i < extract && i < 30; ++i)
    {
        unsigned int d = msvcrt32_fp_int_part(&fp);
        if (d > 9u)
            d = 9u;
        digits[i] = (char)('0' + d);
        msvcrt32_fp_clear_int_part(&fp);
        msvcrt32_fp_mul10(&fp);
    }

    /* Round half-up using the guard digit. */
    if (sig_digits == 0)
    {
        /* Only happens for %f when value < 10^(-prec): e.g. 0.006 with %.2f -> 0.01,
         * or 0.6 with %.0f -> 1 (carry lands in the integer digit when prec == 0). */
        const int round_up = (e10 + 1 + prec == 0 && digits[0] >= '5') ? 1 : 0;
        if (prec == 0)
        {
            M32_F_EMIT(round_up ? '1' : '0');
            if (alt_form)
                M32_F_EMIT('.');
        }
        else
        {
            M32_F_EMIT('0');
            M32_F_EMIT('.');
            for (int i = 0; i < prec; ++i)
            {
                if (i == prec - 1 && round_up)
                    M32_F_EMIT('1');
                else
                    M32_F_EMIT('0');
            }
        }
        out[pos] = '\0';
        return pos;
    }

    if (sig_digits < 30 && digits[sig_digits] >= '5')
    {
        int carry = 1;
        for (int i = sig_digits - 1; i >= 0 && carry; --i)
        {
            if (digits[i] == '9')
            {
                digits[i] = '0';
            }
            else
            {
                ++digits[i];
                carry = 0;
            }
        }
        if (carry)
        {
            for (int i = sig_digits; i > 0; --i)
                digits[i] = digits[i - 1];
            digits[0] = '1';
            ++e10;
            if (lower_spec == 'f' && sig_digits < 24)
                ++sig_digits;
        }
    }

    /* Choose between fixed and scientific form for %g/%G. */
    int use_exp = (lower_spec == 'e');
    int eff_prec = prec;
    if (lower_spec == 'g')
    {
        const int p = (prec == 0) ? 1 : prec;
        if (e10 < -4 || e10 >= p)
        {
            use_exp = 1;
            eff_prec = p - 1;
        }
        else
        {
            use_exp = 0;
            eff_prec = p - 1 - e10;
        }
        if (!alt_form)
        {
            while (sig_digits > 1 && digits[sig_digits - 1] == '0')
                --sig_digits;
            if (use_exp)
                eff_prec = sig_digits - 1;
            else
                eff_prec = (sig_digits - 1 > e10) ? (sig_digits - 1 - e10) : 0;
        }
    }

    if (use_exp)
    {
        M32_F_EMIT(digits[0]);
        if (eff_prec > 0 || alt_form)
        {
            M32_F_EMIT('.');
            for (int i = 1; i <= eff_prec; ++i)
                M32_F_EMIT((i < sig_digits) ? digits[i] : '0');
        }
        M32_F_EMIT(upper ? 'E' : 'e');
        int exp_mag = e10;
        if (exp_mag < 0)
        {
            M32_F_EMIT('-');
            exp_mag = -exp_mag;
        }
        else
        {
            M32_F_EMIT('+');
        }
        if (exp_mag >= 100)
        {
            M32_F_EMIT((char)('0' + (exp_mag / 100) % 10));
            M32_F_EMIT((char)('0' + (exp_mag / 10) % 10));
            M32_F_EMIT((char)('0' + exp_mag % 10));
        }
        else
        {
            M32_F_EMIT((char)('0' + (exp_mag / 10) % 10));
            M32_F_EMIT((char)('0' + exp_mag % 10));
        }
    }
    else
    {
        /* Fixed-point notation. */
        if (e10 < 0)
        {
            M32_F_EMIT('0');
            if (eff_prec > 0 || alt_form)
            {
                M32_F_EMIT('.');
                const int lead_zeros = -e10 - 1;
                for (int i = 0; i < eff_prec; ++i)
                {
                    if (i < lead_zeros)
                        M32_F_EMIT('0');
                    else
                    {
                        const int di = i - lead_zeros;
                        M32_F_EMIT((di < sig_digits) ? digits[di] : '0');
                    }
                }
            }
        }
        else
        {
            const int int_digits = e10 + 1;
            for (int i = 0; i < int_digits; ++i)
                M32_F_EMIT((i < sig_digits) ? digits[i] : '0');
            if (eff_prec > 0 || alt_form)
            {
                M32_F_EMIT('.');
                for (int i = 0; i < eff_prec; ++i)
                {
                    const int di = int_digits + i;
                    M32_F_EMIT((di < sig_digits) ? digits[di] : '0');
                }
            }
        }
    }

#undef M32_F_EMIT
    out[pos] = '\0';
    return pos;
}

#endif /* DUETOS_MSVCRT32_FLOAT_FMT_H */
