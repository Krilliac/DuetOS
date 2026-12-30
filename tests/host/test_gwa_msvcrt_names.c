/* userland/libs/msvcrt/msvcrt_names.c and the floating-point control word of
 * userland/libs/common/crt_fpcontrol.h, over the host's formatter and FPU. */
#include "w2a_c_check.h"

#include <stdarg.h>
#include <stdlib.h>

#include "../../userland/libs/common/crt_fpcontrol.h"

static long long g_now = 0;
static int g_errno_cell = 0;

#define size_t gwa_size_t
#define sprintf gwa_sprintf
#define swprintf gwa_swprintf
#define time gwa_time
#define atoll gwa_atoll
#define __declspec(x)
#include "../../userland/libs/msvcrt/msvcrt_names.c"
#undef __declspec
#undef atoll
#undef time
#undef swprintf
#undef sprintf
#undef size_t

int _vsnprintf(char* buf, gwa_size_t cap, const char* fmt, msvcrt_va_list ap)
{
    return vsnprintf(buf, cap, fmt, ap);
}
int _vsnwprintf(wchar_t16* buf, gwa_size_t cap, const wchar_t16* fmt, msvcrt_va_list ap)
{
    char f[64], o[128];
    int i = 0;
    for (; fmt[i] != 0; ++i)
        f[i] = (char)fmt[i];
    f[i] = 0;
    const int n = vsnprintf(o, sizeof(o), f, ap);
    for (i = 0; i <= n && (gwa_size_t)i < cap; ++i)
        buf[i] = (unsigned char)o[i];
    return n;
}
long long gwa_atoll(const char* s)
{
    return strtoll(s, (char**)0, 10);
}
long long _time64(long long* out)
{
    if (out)
        *out = g_now;
    return g_now;
}
int* _errno(void)
{
    return &g_errno_cell;
}
void msvcrt_tm_from_time(long long t, struct msvcrt_tm* out)
{
    /* 2026-12-05 03:04:09 UTC is the one time this test uses. */
    W2A_EXPECT(t == 1796439849LL);
    memset(out, 0, sizeof(*out));
    out->tm_sec = 9;
    out->tm_min = 4;
    out->tm_hour = 3;
    out->tm_mday = 5;
    out->tm_mon = 11;
    out->tm_year = 126;
}

int main(void)
{
    char s[64];
    wchar_t16 w[40];
    static const wchar_t16 wf[] = {'n', '=', '%', 'd', 0};

    W2A_EXPECT(gwa_sprintf(s, "%d-%s", 42, "ab") == 5 && strcmp(s, "42-ab") == 0);
    W2A_EXPECT(_snprintf(s, 32, "%s", "abc") == 3 && strcmp(s, "abc") == 0);
    W2A_EXPECT(_snprintf(s, 4, "%s", "abcdef") == -1 && strcmp(s, "abc") == 0);
    /* The sizing call; with a buffer, room for nothing is an overflow. */
    W2A_EXPECT(_snprintf((char*)0, 0, "%s", "abc") == 3);
    W2A_EXPECT(_snprintf(s, 0, "%s", "xyz") == -1 && strcmp(s, "abc") == 0);
    W2A_EXPECT(gwa_swprintf(w, wf, 7) == 3 && w[0] == 'n' && w[2] == '7' && w[3] == 0);

    W2A_EXPECT(strcmp(_itoa(-2147483647 - 1, s, 10), "-2147483648") == 0);
    W2A_EXPECT(strcmp(_itoa(-1, s, 16), "ffffffff") == 0);
    W2A_EXPECT(strcmp(_itoa(-1, s, 2), "11111111111111111111111111111111") == 0);
    W2A_EXPECT(strcmp(_itoa(0, s, 10), "0") == 0);
    W2A_EXPECT(strcmp(_itoa(5, s, 1), "") == 0);
    W2A_EXPECT(strcmp(_ltoa(-10L, s, 10), "-10") == 0);
    W2A_EXPECT(strcmp(_ultoa(4294967295UL, s, 10), "4294967295") == 0);
    W2A_EXPECT(strcmp(_ultoa(35UL, s, 36), "z") == 0);
    W2A_EXPECT(_itow(-12, w, 10) == w && w[0] == '-' && w[1] == '1' && w[2] == '2' && w[3] == 0);
    W2A_EXPECT(_atoi64("-9000000000") == -9000000000LL);

    long long t = 0;
    g_now = 1796439849LL;
    W2A_EXPECT(gwa_time(&t) == g_now && t == g_now);
    W2A_EXPECT(strcmp(_strtime(s), "03:04:09") == 0);
    W2A_EXPECT(strcmp(_strdate(s), "12/05/26") == 0);

    int e = -1;
    g_errno_cell = 34;
    W2A_EXPECT(_get_errno(&e) == 0 && e == 34);
    W2A_EXPECT(_get_errno((int*)0) == 22);

    /* Control word: Windows starts a thread with every exception masked. */
    crt_fp_write_mxcsr(0x1F80u);
    W2A_EXPECT(crt_fp_control() == 0x0009001Fu);
    W2A_EXPECT(crt_fp_control_set(0x300u, 0x300u) == 0x0009031Fu); /* _RC_CHOP */
    volatile double minus = -2.0;
    W2A_EXPECT(minus / 3.0 == -0.66666666666666663); /* nearest and chopped agree here */
    volatile double two = 2.0, eleven = 11.0;
    const double chopped = two / eleven;
    crt_fp_write_mxcsr(0x5F80u); /* round up */
    W2A_EXPECT(two / eleven > chopped);
    crt_fp_write_mxcsr(0x7F80u);
    W2A_EXPECT(crt_fp_control_set(0x100u, 0x300u) == 0x0009011Fu); /* _RC_DOWN */
    W2A_EXPECT(crt_fp_read_mxcsr() == 0x3F80u);
    W2A_EXPECT(crt_fp_control_set(0u, 0x300u) == 0x0009001Fu);
    W2A_EXPECT(crt_fp_control_set(0u, 0x00080000u) == 0x0009001Fu); /* not _controlfp's to clear */
    W2A_EXPECT(crt_fp_control_set(0u, 0x8u) == 0x00090017u);        /* unmask divide by zero */
    W2A_EXPECT(crt_fp_read_mxcsr() == 0x1D80u);
    W2A_EXPECT(crt_fp_control_set(8u, 0x8u) == 0x0009001Fu);
    W2A_EXPECT(crt_fp_control_set(0x01000000u, 0x03000000u) == 0x0109001Fu); /* _DN_FLUSH */
    W2A_EXPECT(crt_fp_read_mxcsr() == 0x9FC0u);
    W2A_EXPECT(crt_fp_control_set(0u, 0x03000000u) == 0x0009001Fu);
    W2A_EXPECT(crt_fp_status_clear() == 0u);
    volatile double one = 1.0, three = 3.0, zero = 0.0;
    volatile double q = one / three;
    W2A_EXPECT(crt_fp_status() == 1u); /* _SW_INEXACT */
    q = one / zero;
    (void)q;
    W2A_EXPECT(crt_fp_status_clear() == 9u && crt_fp_status() == 0u);
    return w2a_finish("gwa_msvcrt_names");
}
