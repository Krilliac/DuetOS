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
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
static long long msvcp_random_bytes(void* buf, unsigned long long len);
static void msvcp_random_device_failed(void) __attribute__((noreturn));
#include "../../userland/libs/msvcp140/msvcp140.c"
#pragma pop_macro("__declspec")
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
    kFail = 2,
    kFmtSkipws = 0x0001,
    kFmtDec = 0x0200,
    kFmtOct = 0x0400,
    kFmtHex = 0x0800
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

static void test_hex_integers(void)
{
    char text[] = "0x1A 0Xff deadbeef -0x20 0 0g";
    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtHex;

    int i = 0;
    unsigned int u = 0;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0x1A);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0xFF);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_u32(&g_stream, &u);
    W2A_EXPECT(u == 0xDEADBEEFu);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == -0x20);
    W2A_EXPECT(state() == 0);

    /* Bare "0" in hex is valid zero, not an incomplete "0x" prefix. */
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT(state() == 0);

    /* "0g" in hex parses 0 and leaves 'g' unread. */
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT(state() == 0);
    W2A_EXPECT(msvcp_is_peek(&g_stream) == 'g');

    /* "0x" with no following hex digit must fail and store 0. */
    char bare_prefix[] = "0x";
    stream_reset(bare_prefix, (int)strlen(bare_prefix));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtHex;
    i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT((state() & kFail) != 0);

    char bad_prefix[] = "0xZ";
    stream_reset(bad_prefix, (int)strlen(bad_prefix));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtHex;
    i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT((state() & kFail) != 0);

    /* 64-bit hex limit and overflow. */
    char hex64[] = "0xFFFFFFFFFFFFFFFF 0x10000000000000000";
    stream_reset(hex64, (int)strlen(hex64));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtHex;
    unsigned long long ull = 0;
    msvcp_is_ext_u64(&g_stream, &ull);
    W2A_EXPECT(ull == 0xFFFFFFFFFFFFFFFFULL);
    W2A_EXPECT((state() & kFail) == 0);
    msvcp_is_ext_u64(&g_stream, &ull);
    W2A_EXPECT(ull == 0xFFFFFFFFFFFFFFFFULL);
    W2A_EXPECT((state() & kFail) != 0);
}

static void test_octal_integers(void)
{
    char text[] = "755 0755 -077 08";
    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtOct;

    int i = 0;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0755);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0755);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == -077);
    W2A_EXPECT(state() == 0);

    /* "08" parses octal 0 and leaves '8' unread. */
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT(state() == 0);
    W2A_EXPECT(msvcp_is_peek(&g_stream) == '8');

    /* Leading '8' in octal has no valid digits -> failbit and 0. */
    char non_oct[] = "89";
    stream_reset(non_oct, (int)strlen(non_oct));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtOct;
    i = 77;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT((state() & kFail) != 0);
}

static void test_auto_base_integers(void)
{
    /* basefield == 0: 0x/0X -> hex, leading 0 -> octal, else decimal. */
    char text[] = "0x2A 0X10 0755 0 42 08";
    stream_reset(text, (int)strlen(text));
    g_stream.ios.fmtfl = kFmtSkipws; /* basefield = 0 */

    int i = 0;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 42);
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 16);
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0755);
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 42);
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT(state() == 0);
    W2A_EXPECT(msvcp_is_peek(&g_stream) == '8');

    /* Decimal mode does NOT consume 0x as hex: stops at 'x'. */
    char dec_hex[] = "0x10";
    stream_reset(dec_hex, (int)strlen(dec_hex));
    g_stream.ios.fmtfl = kFmtSkipws | kFmtDec;
    i = 99;
    msvcp_is_ext_i32(&g_stream, &i);
    W2A_EXPECT(i == 0);
    W2A_EXPECT(state() == 0);
    W2A_EXPECT(msvcp_is_peek(&g_stream) == 'x');
}

static int approx_eq(double a, double b, double rel)
{
    double diff = a - b;
    if (diff < 0.0)
    {
        diff = -diff;
    }
    double scale = b < 0.0 ? -b : b;
    if (scale < 1.0)
    {
        scale = 1.0;
    }
    return diff <= rel * scale;
}

static void test_double_exponents(void)
{
    char text[] = "1.5e3 -2.5E-2 .5e+2 1e0 0.0e9999 6.022e23 1.25e-10";
    stream_reset(text, (int)strlen(text));

    double d = 0.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 1500.0);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(approx_eq(d, -0.025, 1e-12));
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 50.0);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 1.0);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 0.0);
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(approx_eq(d, 6.022e23, 1e-12));
    W2A_EXPECT(state() == 0);

    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(approx_eq(d, 1.25e-10, 1e-12));
    W2A_EXPECT(state() == kEof);

    /* Malformed exponent ("1.5e", "1e+", "1eX") must set failbit and store 0. */
    char bad1[] = "1.5e";
    stream_reset(bad1, (int)strlen(bad1));
    d = 42.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 0.0);
    W2A_EXPECT((state() & kFail) != 0);

    char bad2[] = "1e+";
    stream_reset(bad2, (int)strlen(bad2));
    d = 42.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 0.0);
    W2A_EXPECT((state() & kFail) != 0);

    char bad3[] = "1eX";
    stream_reset(bad3, (int)strlen(bad3));
    d = 42.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 0.0);
    W2A_EXPECT((state() & kFail) != 0);

    /* Double overflow -> +/-inf and failbit; underflow -> 0.0 and failbit. */
    char ovf_pos[] = "1e309";
    stream_reset(ovf_pos, (int)strlen(ovf_pos));
    d = 0.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d > 1.7e308 && d == __builtin_huge_val());
    W2A_EXPECT((state() & kFail) != 0);

    char ovf_neg[] = "-1e309";
    stream_reset(ovf_neg, (int)strlen(ovf_neg));
    d = 0.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d < -1.7e308 && d == -__builtin_huge_val());
    W2A_EXPECT((state() & kFail) != 0);

    char udf[] = "1e-400";
    stream_reset(udf, (int)strlen(udf));
    d = 1.0;
    msvcp_is_ext_f64(&g_stream, &d);
    W2A_EXPECT(d == 0.0);
    W2A_EXPECT((state() & kFail) != 0);

    /* Float overflow from valid double exponent -> +inf and failbit. */
    char f32_ovf[] = "1e40";
    stream_reset(f32_ovf, (int)strlen(f32_ovf));
    float f = 0.0f;
    msvcp_is_ext_f32(&g_stream, &f);
    W2A_EXPECT(f == __builtin_huge_valf());
    W2A_EXPECT((state() & kFail) != 0);

    /* Float underflow from valid non-zero double -> 0.0f and failbit. */
    char f32_udf[] = "1e-50";
    stream_reset(f32_udf, (int)strlen(f32_udf));
    f = 1.0f;
    msvcp_is_ext_f32(&g_stream, &f);
    W2A_EXPECT(f == 0.0f);
    W2A_EXPECT((state() & kFail) != 0);
}

static void* manip_hex(void* ios)
{
    msvcp_ios_setf2((MsvcBasicIos*)ios, kFmtHex, 0x0E00);
    return ios;
}

static void* manip_oct(void* ios)
{
    msvcp_ios_setf2((MsvcBasicIos*)ios, kFmtOct, 0x0E00);
    return ios;
}

static void test_ios_manipulators(void)
{
    char text[] = "1f 17";
    stream_reset(text, (int)strlen(text));
    int a = 0;
    int b = 0;
    msvcp_is_ext_manip_ios(&g_stream, manip_hex);
    msvcp_is_ext_i32(&g_stream, &a);
    msvcp_is_ext_manip_ios(&g_stream, manip_oct);
    msvcp_is_ext_i32(&g_stream, &b);
    W2A_EXPECT(a == 0x1F);
    W2A_EXPECT(b == 017);
    W2A_EXPECT(state() == kEof);

    msvcp_ios_unsetf(&g_stream.ios, 0x0E00);
    W2A_EXPECT((msvcp_ios_flags(&g_stream.ios) & 0x0E00) == 0);
}

int main(void)
{
    test_integers_in_sequence();
    test_doubles();
    test_hex_integers();
    test_octal_integers();
    test_auto_base_integers();
    test_double_exponents();
    test_ios_manipulators();
    test_failure_stores_zero();
    test_overflow_clamps();
    test_skipws_gate();
    test_base_underflow_is_eof();
    test_double_inserter();
    return w2a_finish("b1m_msvcp140_istream");
}
