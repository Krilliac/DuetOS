#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 hardware layer: pure helpers shared by sched.cpp,
 * user.cpp and pmm.cpp.
 *
 * Header-only and free of system registers / MMIO so the host tests can
 * compile and drive the exact code the bare-metal kernel runs.
 *
 * Context: no state, no allocation, no locks; safe from any context.
 */

namespace duetos::arch::aarch64::hw
{

// Number of 4 KiB pages an anonymous mmap of `len` bytes needs, or 0 when
// `len` is zero or needs more than `max_pages`. The bound is checked on the
// byte length BEFORE rounding, so a huge length can never wrap the round-up
// to 0 (which used to make mmap "succeed" while mapping nothing).
inline u64 MmapPageCount(u64 len, u64 max_pages)
{
    constexpr u64 kPage = 4096ULL;
    if (len == 0 || max_pages > (~0ULL / kPage) || len > max_pages * kPage)
    {
        return 0;
    }
    return (len + kPage - 1) / kPage;
}

// Where the next anonymous mmap starts after an attempt at `va` that
// mapped `mapped_pages` pages before running out of memory. Pages that did
// map stay owned by the address space, so the cursor must move past them
// or the next mmap collides with them and fails forever.
inline u64 MmapCursorAfterFailure(u64 va, u64 mapped_pages)
{
    return va + mapped_pages * 4096ULL;
}

// nanosleep(req) -> scheduler ticks (rounded up). Saturates instead of
// wrapping: sec * 1e9 overflows u64 past ~18.4e9 seconds, which used to
// turn a very long sleep into a short one. Caller has validated
// 0 <= nsec < 1e9 and sec >= 0. `tick_hz` must be non-zero and <= 1e9.
inline u64 NanosleepTicks(u64 sec, u64 nsec, u64 tick_hz)
{
    const u64 tick_ns = 1000000000ULL / tick_hz;
    // whole seconds in ticks, then the sub-second part rounded up
    const u64 sub = (nsec + tick_ns - 1) / tick_ns;
    constexpr u64 kMaxTicks = 1ULL << 62; // TimerTicks() + kMaxTicks + 1 can never wrap
    if (sec > (kMaxTicks - sub) / tick_hz)
    {
        return kMaxTicks; // effectively forever
    }
    return sec * tick_hz + sub;
}

// Sleep until the tick counter reaches `deadline` unless `stop()` ends it
// first (group exit). One sleep call may return before its time: SleepTicks
// consumes a pending Wake, and that flag can be stale (e.g. a second child
// exit woke a wait4 waiter that was already kReady). So the caller loops on
// the deadline and re-checks `stop()` before committing each sleep. `now()`
// must be monotonic; `sleep_ticks(n)` is called with 1 <= n. Returns true
// when the deadline was reached, false when `stop()` cut the sleep short.
// No state, no allocation; the callables decide thread context.
template <typename NowFn, typename SleepFn, typename StopFn>
inline bool SleepUntilDeadline(u64 deadline, NowFn now, SleepFn sleep_ticks, StopFn stop)
{
    for (;;)
    {
        if (stop())
        {
            return false;
        }
        const u64 t = now();
        if (t >= deadline)
        {
            return true;
        }
        sleep_ticks(deadline - t);
    }
}

// Unlink `t` from a singly linked sleepers list (`T::next`). Returns true
// when it was found and removed.
template <typename T> inline bool SleeperUnlink(T** head, T* t)
{
    T** link = head;
    while (*link != nullptr && *link != t)
    {
        link = &(*link)->next;
    }
    if (*link != t)
    {
        return false;
    }
    *link = t->next;
    t->next = nullptr;
    return true;
}

// PmmInit trusts the DTB reservation list only when nothing was dropped.
// Returns nullptr when usable, else the reason PmmInit must refuse to hand
// out memory (a dropped reservation could be the kernel's own firmware
// carve-out).
inline const char* ReservationTableFault(bool reserved_overflow)
{
    return reserved_overflow ? "firmware reservations overflowed the table" : nullptr;
}

} // namespace duetos::arch::aarch64::hw
