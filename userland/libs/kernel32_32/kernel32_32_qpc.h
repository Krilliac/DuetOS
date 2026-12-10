/*
 * userland/libs/kernel32_32/kernel32_32_qpc.h
 *
 * The QueryPerformanceCounter epoch extension used by the i386
 * (PE32) kernel32 companion. Freestanding: no libc, no kernel
 * headers, no syscalls — pure arithmetic on values the caller
 * supplies, so tests/host/test_kernel32_32_time.cpp can pin it
 * directly.
 *
 * Why this exists at all
 * ---------------------
 * SYS_NOW_NS (18) returns nanoseconds-since-boot in rax — a full
 * 64-bit value. The i386 syscall path cannot carry it: the kernel's
 * un-remap in kernel/arch/x86_64/exceptions.S restores the user's
 * edi/esi and leaves edx holding the caller's own arg3, so a 32-bit
 * caller only ever observes eax. A PE32 kernel32 therefore sees the
 * LOW 32 BITS of the nanosecond counter, which wraps every
 * 2^32 ns ~= 4.295 seconds.
 *
 * Handing that raw value back as QueryPerformanceCounter would break
 * the one property every caller depends on — monotonicity. Elapsed
 * deltas would go negative roughly every four seconds.
 *
 * Duet32QpcExtend rebuilds the high half in user space: it remembers
 * the previous low word and bumps an epoch counter every time the
 * new low word is below the old one. The result is strictly
 * non-decreasing, and exact whenever the caller polls more often
 * than the wrap period. That keeps the 64-bit sibling's contract
 * (userland/libs/kernel32/kernel32_sync.c: QPC counts nanoseconds,
 * QueryPerformanceFrequency reports 1 GHz) intact on i386.
 *
 * Missed wraps: Duet32QpcExtend alone is exact only while the caller
 * polls more often than the wrap period. A process that goes more
 * than ~4.295 s between calls would skip epochs, so
 * Duet32QpcExtendHinted also takes the 100 Hz kernel tick
 * (SYS_PERF_COUNTER, which a PE32 caller observes whole) and uses the
 * tick delta since the previous sample to count how many 2^32 ns wraps
 * the gap spanned. Only DELTAS of the two clocks are compared, so the
 * unknown offset between them does not matter; a wrong wrap count
 * needs the tick delta to disagree with the ns delta by more than
 * 2.147 s, i.e. a relative drift beyond that over the gap (hours at
 * the 100 ppm a PIT/LAPIC vs HPET pair can show).
 */

#ifndef DUETOS_KERNEL32_32_QPC_H
#define DUETOS_KERNEL32_32_QPC_H

/* Caller-owned extension state. Zero-initialised state is valid and
 * starts the sequence at whatever low word the first sample carries;
 * QPC is only ever meaningful as a difference, so a non-zero origin
 * is harmless. */
typedef struct
{
    unsigned int last_low;  /* previous sample's low 32 bits */
    unsigned int epoch;     /* count of observed wraps */
    unsigned int last_tick; /* previous sample's 100 Hz kernel tick (hinted form) */
    unsigned int primed;    /* non-zero once last_tick is valid */
} Duet32QpcState;

/* Kernel tick period in nanoseconds (SYS_PERF_COUNTER runs at 100 Hz). */
#define DUET32_QPC_TICK_NS 10000000ULL

/* Fold `now_low` into `st` and return the extended 64-bit count.
 * Not reentrant — the caller serialises access (kernel32_32_time.c
 * holds a spinlock across the call). */
static inline unsigned long long Duet32QpcExtend(Duet32QpcState* st, unsigned int now_low)
{
    if (st == (Duet32QpcState*)0)
        return (unsigned long long)now_low;
    /* A low word below the previous one can only mean the 32-bit
     * counter rolled over: SYS_NOW_NS is monotonic in the kernel.
     * Equality is not a wrap — two calls inside the same nanosecond
     * must report the same value, not jump a whole epoch. */
    if (now_low < st->last_low)
        ++st->epoch;
    st->last_low = now_low;
    return ((unsigned long long)st->epoch << 32) | (unsigned long long)now_low;
}

/* Like Duet32QpcExtend, but `tick_10ms` (the low 32 bits of the 100 Hz
 * SYS_PERF_COUNTER value) lets it recover wraps the caller slept
 * through. The ns delta since the last sample is known modulo 2^32
 * from the low words; the tick delta, scaled to ns, picks which
 * multiple of 2^32 it was (rounded to nearest). The first sample, a
 * NULL state, or a tick that did not advance fall back to the plain
 * single-wrap logic, so the result is never smaller than
 * Duet32QpcExtend's. Not reentrant; the caller serialises access. */
static inline unsigned long long Duet32QpcExtendHinted(Duet32QpcState* st, unsigned int now_low, unsigned int tick_10ms)
{
    if (st == (Duet32QpcState*)0)
        return (unsigned long long)now_low;
    if (!st->primed)
    {
        st->primed = 1u;
        st->last_tick = tick_10ms;
        return Duet32QpcExtend(st, now_low);
    }
    const unsigned int low_delta = now_low - st->last_low; /* ns advance mod 2^32 */
    const unsigned long long tick_ns =
        (unsigned long long)(unsigned int)(tick_10ms - st->last_tick) * DUET32_QPC_TICK_NS;
    unsigned long long wraps = 0;
    if (tick_ns > (unsigned long long)low_delta)
        wraps = (tick_ns - (unsigned long long)low_delta + 0x80000000ULL) >> 32;
    const unsigned long long prev = ((unsigned long long)st->epoch << 32) | (unsigned long long)st->last_low;
    const unsigned long long ext = prev + (unsigned long long)low_delta + (wraps << 32);
    st->epoch = (unsigned int)(ext >> 32);
    st->last_low = now_low;
    st->last_tick = tick_10ms;
    return ext;
}

#endif /* DUETOS_KERNEL32_32_QPC_H */
