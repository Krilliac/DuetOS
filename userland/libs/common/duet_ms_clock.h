/*
 * userland/libs/common/duet_ms_clock.h
 *
 * Milliseconds since boot in 1 ms steps, for timeGetTime.
 *
 * The kernel has two clocks. SYS_PERF_COUNTER counts 10 ms ticks; it includes
 * time asleep, and GetTickCount is that count times ten. SYS_NOW_NS counts
 * nanoseconds, but a 32-bit program sees only its low half, which goes round
 * every 4.3 s. This clock starts at the tick count and moves with the
 * nanoseconds; whenever the ticks are ahead (after a sleep, or after more than
 * one turn of the low half without a reading) it moves up to them. So it does
 * not go back, and stays within one tick of GetTickCount.
 *
 * No lock: a thread that is suspended or ended in here holds nobody up. All
 * that is shared is one 64-bit word, a point in time as {low nanoseconds,
 * milliseconds}, 0 before the first reading.
 */

#ifndef DUETOS_COMMON_DUET_MS_CLOCK_H
#define DUETOS_COMMON_DUET_MS_CLOCK_H

#define DUET_MS_CLOCK_MOVE_NS 10000000u /* move the shared point on after this */
#define DUET_MS_CLOCK_SLOW_TICKS 100u   /* one reading may take this long */

/* `ticks` and `now_ns` return the low half of the two counters. */
static inline unsigned duet_ms_clock_read(unsigned long long* point, unsigned (*ticks)(void), unsigned (*now_ns)(void))
{
    for (;;)
    {
        /* In this order: the point and the ticks are never newer than `ns`. */
        unsigned long long seen = __atomic_load_n(point, __ATOMIC_ACQUIRE);
        const unsigned tick = ticks();
        const unsigned ns = now_ns();
        if (ticks() - tick > DUET_MS_CLOCK_SLOW_TICKS)
            continue; /* suspended in between: the three do not belong together */

        const unsigned tick_ms = tick * 10u;
        unsigned ref_ns = (unsigned)(seen >> 32);
        unsigned ms = (unsigned)seen;
        const unsigned delta = ns - ref_ns;
        ms += delta / 1000000u;
        ref_ns += delta - delta % 1000000u;
        const unsigned behind = tick_ms - ms;
        const int jump = seen == 0u || (behind != 0u && behind < 0x80000000u);
        if (jump)
        {
            ms = tick_ms;
            ref_ns = ns;
        }
        if (!jump && delta < DUET_MS_CLOCK_MOVE_NS)
            return ms;
        const unsigned long long moved = ((unsigned long long)ref_ns << 32) | ms;
        if (__atomic_compare_exchange_n(point, &seen, moved, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return ms;
    }
}

#endif /* DUETOS_COMMON_DUET_MS_CLOCK_H */
