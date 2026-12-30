/* tests/host/w2a_c_check.h -- tiny EXPECT framework for the C host tests
 * that include a freestanding userland DLL translation unit directly
 * (test_w2a_*.c). Those DLL sources are C, not C++, so they cannot use
 * host_test_helper.h. A failed expectation prints one greppable line and
 * bumps the counter; main returns non-zero on any failure.
 *
 * Also provides the shared SYS_RANDOM_BYTES (212) mock used by the RNG
 * tests: it records each call and fills the buffer from a deterministic
 * counter stream that no tick-seeded LCG reproduces, honouring the kernel's
 * 1 MiB per-call cap and an injectable short count.
 *
 * Single-threaded test use only; all state is file-static. */
#ifndef DUETOS_W2A_C_CHECK_H
#define DUETOS_W2A_C_CHECK_H

#include <stdio.h>
#include <string.h>

static int g_w2a_failures = 0;

#define W2A_EXPECT(cond)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            printf("%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond);                                                    \
            ++g_w2a_failures;                                                                                          \
        }                                                                                                              \
    } while (0)

static inline int w2a_finish(const char* name)
{
    if (g_w2a_failures == 0)
    {
        printf("PASS: %s\n", name);
        return 0;
    }
    printf("FAIL: %s (%d expectation(s) failed)\n", name, g_w2a_failures);
    fflush(stdout); /* LeakSanitizer ends the process without it, and the lines above are lost */
    return 1;
}

/* ---- SYS_RANDOM_BYTES mock -------------------------------------------- */

#define W2A_KERNEL_RANDOM_MAX (1ULL << 20) /* kernel kRandomBytesMax */

static unsigned long long g_w2a_rng_calls = 0;
static unsigned long long g_w2a_rng_bytes = 0;
static unsigned long long g_w2a_rng_last_len = 0;
static long long g_w2a_rng_short_by = 0; /* >0: report this many bytes fewer */
static int g_w2a_rng_fail = 0;           /* 1: report 0 (refused buffer) */
static unsigned int g_w2a_rng_stream = 0x51u;

static inline void w2a_rng_reset(void)
{
    g_w2a_rng_calls = 0;
    g_w2a_rng_bytes = 0;
    g_w2a_rng_last_len = 0;
    g_w2a_rng_short_by = 0;
    g_w2a_rng_fail = 0;
}

/* Byte i of the mock stream: a counter run through a fixed odd multiplier
 * so consecutive calls differ and the sequence is checkable. */
static inline unsigned char w2a_rng_stream_byte(unsigned int n)
{
    return (unsigned char)((n * 0x9Du) ^ (n >> 8) ^ 0x3Cu);
}

static inline long long w2a_mock_random_bytes(void* buf, unsigned long long len)
{
    ++g_w2a_rng_calls;
    g_w2a_rng_last_len = len;
    if (g_w2a_rng_fail || buf == 0 || len == 0)
        return 0;
    if (len > W2A_KERNEL_RANDOM_MAX)
        len = W2A_KERNEL_RANDOM_MAX;
    unsigned long long n = len;
    if (g_w2a_rng_short_by > 0 && (unsigned long long)g_w2a_rng_short_by < n)
        n -= (unsigned long long)g_w2a_rng_short_by;
    unsigned char* p = (unsigned char*)buf;
    for (unsigned long long i = 0; i < n; ++i)
        p[i] = w2a_rng_stream_byte(g_w2a_rng_stream++);
    g_w2a_rng_bytes += n;
    return (long long)n;
}

/* The exact bytes the next `len`-byte draw would produce. */
static inline void w2a_rng_expected(unsigned char* out, unsigned int len, unsigned int start)
{
    for (unsigned int i = 0; i < len; ++i)
        out[i] = w2a_rng_stream_byte(start + i);
}

/* ---- last-error mock --------------------------------------------------- */

/* Win32 last-error is per thread (the shipping DLLs set it through
 * SYS_SETLASTERROR into the calling thread's slot), so the recorder is
 * thread-local too: a test that calls the API from several threads sees
 * only its own thread's error, and the writes never race. */
static _Thread_local unsigned int g_w2a_last_error = 0;

#endif /* DUETOS_W2A_C_CHECK_H */
