/*
 * userland/libs/common/duet_checked_mul.h
 *
 * Overflow-checked 32-bit size multiply for the i386 (PE32) CRT companions,
 * where size_t is 32 bits and `n * sz` silently wraps. Freestanding: no
 * includes, no libc. Pure function; no state, safe from any thread.
 */

#ifndef DUETOS_COMMON_DUET_CHECKED_MUL_H
#define DUETOS_COMMON_DUET_CHECKED_MUL_H

/* Computes a * b into *out. Returns 1 on success, 0 when the product does not
 * fit in 32 bits (in which case *out is left unchanged). */
static inline int duet_mul_size32_checked(unsigned int a, unsigned int b, unsigned int* out)
{
    if (a != 0u && b > 0xFFFFFFFFu / a)
        return 0;
    *out = a * b;
    return 1;
}

#endif /* DUETOS_COMMON_DUET_CHECKED_MUL_H */
