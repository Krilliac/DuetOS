/* b1m: msvcp140 narrow-istream numeric extractors (operator>>(int&), (unsigned&),
 * (long long&), (unsigned long long&), (float&), (double&)) and the skipws gate
 * in the istream prefix. Includes the shipping msvcp140.c; the stream is a real
 * MsvcStdStreamObj over a streambuf whose get area is preloaded with the text, so
 * no syscall is reached (end of text -> the base streambuf's underflow = EOF).
 *
 * Properties asserted:
 *   - each type parses its decimal text and consumes exactly it, leaving the
 *     following token readable;
 *   - eofbit is set when the number ends the input, failbit when no digit is
 *     read; on no digit the destination is stored as 0, on overflow it is clamped
 *     to the type limit (both with failbit), and a failed sentry leaves it untouched;
 *   - leading whitespace is skipped only while skipws (0x1) is set in the format
 *     flags. The old check tested 0x200 (std::dec), so clearing skipws never
 *     took effect and a stream without dec skipped whitespace anyway;
 *   - the base streambuf answers eof from underflow (sgetc on an empty get area);
 *   - the double inserter (same TU, through a put area) prints -0.0 as "-0",
 *     NaN as "nan", +/-2^64 as "inf" / "-inf", and fixed values with up to 4
 *     trimmed decimals. */
#include <setjmp.h>

#define DUETOS_MSVCP140_HOST_TEST 1
#define size_t msvcp_size_t
#define __declspec(x)
static long long msvcp_random_bytes(void* buf, unsigned long long len);
static void msvcp_random_device_failed(void) __attribute__((noreturn));
#include "../../userland/libs/msvcp140/msvcp140.c"
#undef __declspec
#undef size_t

#include "w2a_c_check.h"

static long long msvcp_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}

static void msvcp_random_device_failed(void)
{
    for (;;)
    {
    }
}

enum
{
    kEof = 1,
    kFail = 2
};

static MsvcStreambufA g_sb;
static MsvcStdStreamObj g_stream;

/* Point the stream at `text` (not copied; must outlive the reads). */
static void stream_reset(char* text, int len)
{
    memset(&g_sb, 0, sizeof(g_sb));
    msvcp_sb_a_ctor(&g_sb);
    msvcp_sb_a_setg(&g_sb, text, text, text + len);
    memset(&g_stream, 0, sizeof(g_stream));
    g_stream.vbptr = g_msvcp_ostream_vbtable;
    (void)msvcp_stream_ctor_sb(&g_stream, &g_sb);
}

static int state(void)
{
    return g_stream.ios.mystate;
}

static void test_integers_in_sequence(void)
{
    char text[] = "  42 -17 3000000000 -9000000000 18446744073709551615";
    stream_reset(text, (int)strlen(text));
    int i = 0;
    unsigned int u = 0;
    long long ll = 0;
    unsigned long long ull = 0;

    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 42);
    W2A_EXPECT(state() == 0);
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == -17);
    msvcp_is_ext_u32(&g_stream, &u);
    W2A_EXPECT(u == 3000000000u);
    msvcp_is_ext_i64(&g_stream, &ll);
    W2A_EXPECT(ll == -9000000000LL);
    W2A_EXPECT(state() == 0);
    msvcp_is_ext_u64(&g_stream, &ull);
    W2A_EXPECT(ull == 18446744073709551615ULL);
    W2A_EXPECT(state() == kEof); /* number ran to the end of input */
}

static void test_doubles(void)
{
    char text[] = "3.25 -0.5 7 1.125";
    stream_reset(text, (int)strlen(text));
    double d = 0.0;
    float f = 0.0f;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 3.25);
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == -0.5);
    msvcp_is_ext_f32(&g_stream, &f);
    W2A_EXPECT(f == 7.0f);
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 1.125);
    W2A_EXPECT(state() == kEof);
}

static void test_failure_stores_zero(void)
{
    /* MSVC num_get stores 0 and sets failbit when no digit is read. */
    char text[] = "abc";
    stream_reset(text, (int)strlen(text));
    int i = 1234;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT((state() & kFail) != 0);

    /* Once failed, the sentry fails and the destination is untouched. */
    int j = 99;
    msvcp_is_ext_i32(&g_stream, &j);
    W2A_EXPECT(j == 99);

    char only_sign[] = "-";
    stream_reset(only_sign, 1);
    long long ll = 55;
    msvcp_is_ext_i64(&g_stream, &ll);
    W2A_EXPECT(ll == 0);
    W2A_EXPECT((state() & kFail) != 0);

    /* A null destination fails the stream. */
    char num[] = "5";
    stream_reset(num, 1);
    msvcp_is_ext_i32(&g_stream, (int*)0);
    W2A_EXPECT((state() & kFail) != 0);
}

static void test_overflow_clamps(void)
{
    int i = 0;
    char big[] = "99999999999";
    stream_reset(big, (int)strlen(big));
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 2147483647);
    W2A_EXPECT((state() & kFail) != 0);

    char neg[] = "-99999999999";
    stream_reset(neg, (int)strlen(neg));
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == (-2147483647 - 1));
    W2A_EXPECT((state() & kFail) != 0);

    unsigned int u = 0;
    char ubig[] = "4294967296";
    stream_reset(ubig, (int)strlen(ubig));
    msvcp_is_ext_u32(&g_stream, &u);
    W2A_EXPECT(u == 0xFFFFFFFFu);
    W2A_EXPECT((state() & kFail) != 0);

    long long ll = 0;
    char huge[] = "99999999999999999999999";
    stream_reset(huge, (int)strlen(huge));
    msvcp_is_ext_i64(&g_stream, &ll);
    W2A_EXPECT(ll == 9223372036854775807LL);
    W2A_EXPECT((state() & kFail) != 0);

    unsigned long long ull = 0;
    stream_reset(huge, (int)strlen(huge));
    msvcp_is_ext_u64(&g_stream, &ull);
    W2A_EXPECT(ull == 0xFFFFFFFFFFFFFFFFULL);
    W2A_EXPECT((state() & kFail) != 0);

    /* Exact limits are not overflow. */
    char lim[] = "2147483647";
    stream_reset(lim, (int)strlen(lim));
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 2147483647);
    W2A_EXPECT((state() & kFail) == 0);
}

static void test_skipws_gate(void)
{
    char text[] = "   9";
    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = 0; /* skipws clear, dec clear */
    int i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0); /* sentinel 77 overwritten: no digit stores 0 and sets failbit */
    W2A_EXPECT((state() & kFail) != 0);

    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = 0x1; /* skipws only: whitespace skipped even without dec */
    i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 9);

    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = 0x200; /* dec only: must NOT skip (the old gate tested this bit) */
    i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT((state() & kFail) != 0);
}

static void test_base_underflow_is_eof(void)
{
    char text[] = "";
    stream_reset(text, 0);
    W2A_EXPECT(msvcp_sb_a_sgetc(&g_sb) == -1);
}

/* Insert `v` into a fresh put area and compare the emitted text. */
static int f64_prints(double v, const char* want)
{
    char out[64];
    char empty[] = "";
    memset(out, 0, sizeof(out));
    stream_reset(empty, 0);
    msvcp_sb_a_setp2(&g_sb, out, out + sizeof(out) - 1);
    (void)msvcp_os_ins_f64(&g_stream, v);
    if (strcmp(out, want) != 0)
    {
        printf("f64 inserter: got \"%s\", want \"%s\"\n", out, want);
        return 0;
    }
    return 1;
}

static void test_double_inserter(void)
{
    W2A_EXPECT(f64_prints(-0.0, "-0"));
    W2A_EXPECT(f64_prints(0.0, "0"));
    W2A_EXPECT(f64_prints(27182.8125, "27182.8125"));
    W2A_EXPECT(f64_prints(-2.5, "-2.5"));
    W2A_EXPECT(f64_prints(__builtin_nan(""), "nan"));
    W2A_EXPECT(f64_prints(18446744073709551616.0, "inf"));
    W2A_EXPECT(f64_prints(-18446744073709551616.0, "-inf"));
}

int main(void)
{
    test_integers_in_sequence();
    test_doubles();
    test_failure_stores_zero();
    test_overflow_clamps();
    test_skipws_gate();
    test_base_underflow_is_eof();
    test_double_inserter();
    return w2a_finish("b1m_msvcp140_istream");
}
