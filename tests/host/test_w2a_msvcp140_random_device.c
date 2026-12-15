/* w2a2: msvcp140 std::random_device (?_Random_device@std@@YAIXZ) was a
 * perf-counter-seeded LCG. It now returns 4 bytes from SYS_RANDOM_BYTES
 * verbatim and, when the kernel cannot supply them, takes the STL's
 * _Xruntime_error path (msvcp_terminate) instead of returning a
 * predictable value. Includes the shipping msvcp140.c with
 * DUETOS_MSVCP140_HOST_TEST mocks; the failure hook longjmps back. */
#include <setjmp.h>

#define DUETOS_MSVCP140_HOST_TEST 1
/* msvcp140.c typedefs size_t as unsigned long long; keep it from
 * clashing with the host libc typedef pulled in below. */
#define size_t msvcp_size_t
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
static long long msvcp_random_bytes(void* buf, unsigned long long len);
static void msvcp_random_device_failed(void) __attribute__((noreturn));
#include "../../userland/libs/msvcp140/msvcp140.c"
#pragma pop_macro("__declspec")
#undef size_t

#include "w2a_c_check.h"

static jmp_buf g_fail_jmp;
static int g_fail_calls = 0;

static long long msvcp_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}

static void msvcp_random_device_failed(void)
{
    ++g_fail_calls;
    longjmp(g_fail_jmp, 1);
}

static void test_values_from_kernel(void)
{
    for (int i = 0; i < 3; ++i)
    {
        w2a_rng_reset();
        g_w2a_rng_stream = 0x51u + (unsigned int)i * 7u;
        const unsigned int start = g_w2a_rng_stream;
        const unsigned int v = msvcp_random_device();
        unsigned char raw[4];
        w2a_rng_expected(raw, 4, start);
        W2A_EXPECT(g_w2a_rng_calls == 1);
        W2A_EXPECT(g_w2a_rng_last_len == 4);
        W2A_EXPECT(v ==
                   ((unsigned)raw[0] | ((unsigned)raw[1] << 8) | ((unsigned)raw[2] << 16) | ((unsigned)raw[3] << 24)));
    }
}

static void test_failure_does_not_return_value(void)
{
    volatile int returned = 0;
    g_fail_calls = 0;
    w2a_rng_reset();
    g_w2a_rng_short_by = 1;
    if (setjmp(g_fail_jmp) == 0)
    {
        (void)msvcp_random_device();
        returned = 1;
    }
    W2A_EXPECT(returned == 0);
    W2A_EXPECT(g_fail_calls == 1);

    w2a_rng_reset();
    g_w2a_rng_fail = 1;
    returned = 0;
    if (setjmp(g_fail_jmp) == 0)
    {
        (void)msvcp_random_device();
        returned = 1;
    }
    W2A_EXPECT(returned == 0);
    W2A_EXPECT(g_fail_calls == 2);
    w2a_rng_reset();
}

int main(void)
{
    test_values_from_kernel();
    test_failure_does_not_return_value();
    return w2a_finish("w2a_msvcp140_random_device");
}
