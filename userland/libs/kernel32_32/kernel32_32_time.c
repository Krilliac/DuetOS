/*
 * userland/libs/kernel32_32/kernel32_32_time.c
 *
 * Wall-clock and performance-counter exports for the i386 (PE32)
 * kernel32 companion. Mirrors userland/libs/kernel32/kernel32_sync.c
 * (the x86_64 sibling) in contract — QueryPerformanceCounter counts
 * nanoseconds and QueryPerformanceFrequency reports 1 GHz — but not
 * in mechanism, because the i386 syscall return path is 32 bits wide.
 *
 * Two 64-bit values have to cross that boundary here:
 *
 *   FILETIME. The x86_64 sibling reads SYS_GETTIME_FT (17), which
 *   returns the whole 100 ns tick count in rax. A 32-bit caller
 *   would see only the low half — a FILETIME that wraps every ~7.16
 *   minutes and decodes to a nonsense calendar date. Instead we use
 *   the pair the kernel provides for exactly this shape:
 *   SYS_GETTIME_ST (40) fills a caller-owned 16-byte SYSTEMTIME and
 *   SYS_ST_TO_FT (41) converts it into a caller-owned FILETIME. Both
 *   move their payload through user pointers, so the full 64 bits
 *   survive.
 *
 *   Performance counter. SYS_NOW_NS (18) has no out-pointer form, so
 *   the low 32 bits are all we get and the epoch is rebuilt in user
 *   space — see kernel32_32_qpc.h for the reconstruction and its
 *   documented limit.
 *
 * SYSTEMTIME (8 WORDs) and FILETIME (2 DWORDs) have identical layout
 * on i386 and x86_64, so neither struct needs an i386-specific shape.
 */

#include "kernel32_32_internal.h"
#include "kernel32_32_qpc.h"

/* ------------------------------------------------------------------
 * Wall clock
 * ------------------------------------------------------------------ */

/* SYSTEMTIME — 8 WORDs, 16 bytes. Same on i386 and x86_64. */
typedef struct
{
    unsigned short wYear;
    unsigned short wMonth;
    unsigned short wDayOfWeek;
    unsigned short wDay;
    unsigned short wHour;
    unsigned short wMinute;
    unsigned short wSecond;
    unsigned short wMilliseconds;
} DUET32_SYSTEMTIME;

/* FILETIME — 2 DWORDs, 8 bytes. Same on i386 and x86_64. */
typedef struct
{
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} DUET32_FILETIME;

__declspec(dllexport) void __stdcall GetSystemTime(DUET32_SYSTEMTIME* lpSystemTime)
{
    if (lpSystemTime == (DUET32_SYSTEMTIME*)0)
        return;
    if (duet_syscall1(40 /* SYS_GETTIME_ST */, (unsigned)(unsigned long)lpSystemTime) != 0)
    {
        /* EFAULT — leave a zeroed struct rather than whatever the
         * caller's stack happened to hold. */
        unsigned char* p = (unsigned char*)lpSystemTime;
        for (int i = 0; i < 16; ++i)
            p[i] = 0;
    }
}

__declspec(dllexport) void __stdcall GetSystemTimeAsFileTime(DUET32_FILETIME* lpSystemTimeAsFileTime)
{
    if (lpSystemTimeAsFileTime == (DUET32_FILETIME*)0)
        return;
    lpSystemTimeAsFileTime->dwLowDateTime = 0;
    lpSystemTimeAsFileTime->dwHighDateTime = 0;

    DUET32_SYSTEMTIME st;
    if (duet_syscall1(40 /* SYS_GETTIME_ST */, (unsigned)(unsigned long)&st) != 0)
        return;
    duet_syscall2(41 /* SYS_ST_TO_FT */, (unsigned)(unsigned long)&st, (unsigned)(unsigned long)lpSystemTimeAsFileTime);
}

/* ------------------------------------------------------------------
 * Performance counter
 * ------------------------------------------------------------------ */

/* The epoch state is process-wide, so concurrent QPC callers have to
 * be serialised or two threads racing across a wrap could each bump
 * the epoch. A 32-bit test-and-set is enough: the critical section is
 * three loads and two stores, and SYS_YIELD keeps a loser from
 * burning its slice. */
static Duet32QpcState g_qpc_state;
static volatile int g_qpc_lock;

__declspec(dllexport) BOOL __stdcall QueryPerformanceCounter(DUET32_FILETIME* lpPerformanceCount)
{
    const unsigned now_low = (unsigned)duet_syscall0(18 /* SYS_NOW_NS */);
    /* 100 Hz kernel tick, sampled right after the ns counter, lets the
     * extender count wraps slept through (see kernel32_32_qpc.h). */
    const unsigned tick = (unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */);

    int expected = 0;
    while (!__atomic_compare_exchange_n(&g_qpc_lock, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        expected = 0;
        duet_syscall0(3 /* SYS_YIELD */);
    }
    const unsigned long long extended = Duet32QpcExtendHinted(&g_qpc_state, now_low, tick);
    __atomic_store_n(&g_qpc_lock, 0, __ATOMIC_RELEASE);

    /* LARGE_INTEGER is two DWORDs on i386 — same 8-byte footprint as
     * FILETIME, so the struct is reused rather than duplicated. */
    if (lpPerformanceCount != (DUET32_FILETIME*)0)
    {
        lpPerformanceCount->dwLowDateTime = (DWORD)(extended & 0xFFFFFFFFu);
        lpPerformanceCount->dwHighDateTime = (DWORD)(extended >> 32);
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall QueryPerformanceFrequency(DUET32_FILETIME* lpFrequency)
{
    /* 1 GHz — pairs with QPC's nanosecond return so a difference
     * divided by the frequency yields seconds. Identical to the
     * x86_64 sibling's answer. */
    if (lpFrequency != (DUET32_FILETIME*)0)
    {
        lpFrequency->dwLowDateTime = 1000000000u;
        lpFrequency->dwHighDateTime = 0;
    }
    return 1;
}

/* Freestanding 64/32 shift-subtract division — avoids MSVC i386
 * __aulldiv/__aullrem compiler-rt calls in -nostdlib builds. */
static unsigned long long k32_u64_divmod32(unsigned long long num, unsigned int den, unsigned int* rem_out)
{
    unsigned long long q = 0;
    unsigned long long r = 0;
    for (int i = 63; i >= 0; --i)
    {
        r = (r << 1) | ((num >> i) & 1ULL);
        if (r >= (unsigned long long)den)
        {
            r -= (unsigned long long)den;
            q |= (1ULL << i);
        }
    }
    if (rem_out)
        *rem_out = (unsigned int)r;
    return q;
}

__declspec(dllexport) BOOL __stdcall FileTimeToLocalFileTime(const DUET32_FILETIME* lpFileTime,
                                                             DUET32_FILETIME* lpLocalFileTime)
{
    if (!lpFileTime || !lpLocalFileTime)
        return 0;
    /* DuetOS operates in UTC. */
    lpLocalFileTime->dwLowDateTime = lpFileTime->dwLowDateTime;
    lpLocalFileTime->dwHighDateTime = lpFileTime->dwHighDateTime;
    return 1;
}

__declspec(dllexport) BOOL __stdcall FileTimeToSystemTime(const DUET32_FILETIME* lpFileTime,
                                                          DUET32_SYSTEMTIME* lpSystemTime)
{
    if (!lpFileTime || !lpSystemTime)
        return 0;
    const unsigned long long ticks =
        ((unsigned long long)lpFileTime->dwHighDateTime << 32) | (unsigned long long)lpFileTime->dwLowDateTime;
    unsigned int sub_100ns = 0;
    const unsigned long long total_sec = k32_u64_divmod32(ticks, 10000000u, &sub_100ns);
    unsigned int sec_of_day = 0;
    unsigned long long days = k32_u64_divmod32(total_sec, 86400u, &sec_of_day);

    lpSystemTime->wMilliseconds = (unsigned short)(sub_100ns / 10000u);
    lpSystemTime->wHour = (unsigned short)(sec_of_day / 3600u);
    sec_of_day %= 3600u;
    lpSystemTime->wMinute = (unsigned short)(sec_of_day / 60u);
    lpSystemTime->wSecond = (unsigned short)(sec_of_day % 60u);
    /* 1601-01-01 was Monday (wDayOfWeek = 1). */
    unsigned int dow_rem = 0;
    (void)k32_u64_divmod32(days + 1ULL, 7u, &dow_rem);
    lpSystemTime->wDayOfWeek = (unsigned short)dow_rem;

    unsigned int year = 1601u;
    for (;;)
    {
        const int leap = ((year % 4u == 0u && year % 100u != 0u) || (year % 400u == 0u));
        const unsigned int yd = leap ? 366u : 365u;
        if (days < (unsigned long long)yd)
            break;
        days -= (unsigned long long)yd;
        ++year;
        if (year > 9999u)
            return 0;
    }
    static const unsigned char kMd[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const int leap = ((year % 4u == 0u && year % 100u != 0u) || (year % 400u == 0u));
    unsigned int month = 0u;
    while (month < 12u)
    {
        unsigned int md = kMd[month] + ((month == 1u && leap) ? 1u : 0u);
        if (days < (unsigned long long)md)
            break;
        days -= (unsigned long long)md;
        ++month;
    }
    lpSystemTime->wYear = (unsigned short)year;
    lpSystemTime->wMonth = (unsigned short)(month + 1u);
    lpSystemTime->wDay = (unsigned short)(days + 1u);
    return 1;
}

static void k32_put_dec(wchar_t16* p, unsigned int v, int digits)
{
    for (int i = digits - 1; i >= 0; --i)
    {
        p[i] = (wchar_t16)('0' + (v % 10u));
        v /= 10u;
    }
}

__declspec(dllexport) int __stdcall GetDateFormatW(DWORD Locale, DWORD dwFlags, const DUET32_SYSTEMTIME* lpDate,
                                                   const wchar_t16* lpFormat, wchar_t16* lpDateStr, int cchDate)
{
    (void)Locale;
    (void)dwFlags;
    (void)lpFormat;
    DUET32_SYSTEMTIME st;
    if (lpDate)
        st = *lpDate;
    else
        GetSystemTime(&st);
    wchar_t16 buf[16];
    k32_put_dec(buf + 0, st.wYear, 4);
    buf[4] = '-';
    k32_put_dec(buf + 5, st.wMonth, 2);
    buf[7] = '-';
    k32_put_dec(buf + 8, st.wDay, 2);
    buf[10] = 0;
    const int need = 11; /* 10 chars + NUL */
    if (cchDate == 0 || lpDateStr == (wchar_t16*)0)
        return need;
    if (cchDate < need)
    {
        SetLastError(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    for (int i = 0; i < need; ++i)
        lpDateStr[i] = buf[i];
    return need;
}

__declspec(dllexport) int __stdcall GetTimeFormatW(DWORD Locale, DWORD dwFlags, const DUET32_SYSTEMTIME* lpTime,
                                                   const wchar_t16* lpFormat, wchar_t16* lpTimeStr, int cchTime)
{
    (void)Locale;
    (void)dwFlags;
    (void)lpFormat;
    DUET32_SYSTEMTIME st;
    if (lpTime)
        st = *lpTime;
    else
        GetSystemTime(&st);
    wchar_t16 buf[16];
    k32_put_dec(buf + 0, st.wHour, 2);
    buf[2] = ':';
    k32_put_dec(buf + 3, st.wMinute, 2);
    buf[5] = ':';
    k32_put_dec(buf + 6, st.wSecond, 2);
    buf[8] = 0;
    const int need = 9; /* 8 chars + NUL */
    if (cchTime == 0 || lpTimeStr == (wchar_t16*)0)
        return need;
    if (cchTime < need)
    {
        SetLastError(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    for (int i = 0; i < need; ++i)
        lpTimeStr[i] = buf[i];
    return need;
}
