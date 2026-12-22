// The calculator by its keys: every sum is typed as a user types it and the
// display is compared. The evaluation core and the key dispatch are cut from
// kernel/apps/calculator.cpp by tests/host/CMakeLists.txt, so the numbers go
// through the shipped parser, arithmetic and formatter.

#include "host_test_helper.h"

#include "apps/calculator.h"

#include <cstdint>
#include <cstring>
#include <initializer_list>

namespace duetos::apps::calculator
{
using duetos::drivers::video::kWindowInvalid;
#include "calc_keys_core.inc"
#include "calc_keys_dispatch.inc"
} // namespace duetos::apps::calculator

using namespace duetos::apps::calculator;

namespace
{

struct Sum
{
    const char* name; // which sum must give which result
    const char* keys;
    const char* display; // "ERR": the result does not fit and the display says so
};

// Types `keys` into a calculator with cleared memory.
const char* Type(const char* keys)
{
    HandleMemClear();
    HandleClear();
    for (const char* k = keys; *k != '\0'; ++k)
        DispatchKeyCore(*k);
    return g_state.display;
}

template <duetos::u32 N> void Check(const Sum (&sums)[N])
{
    for (const Sum& s : sums)
    {
        const char* got = Type(s.keys);
        if (std::strcmp(got, s.display) != 0)
        {
            std::printf("%s: keys [%s] display [%s], expected [%s]\n", s.name, s.keys, got, s.display);
            EXPECT_TRUE(false);
        }
    }
}

// '*' and '/' show ERR only when the result itself does not fit; the value in
// between (dividend x 10^6, fraction x other operand) may be larger than i64.
void TestProductsAndQuotients()
{
    const Sum sums[] = {
        {"eight_over_two_is_four", "8/2=", "4"},
        {"9223372_over_two_is_4611686", "9223372/2=", "4611686"},
        {"ten_million_over_two_is_five_million", "10000000/2=", "5000000"},
        {"9223373_over_one_is_9223373", "9223373/1=", "9223373"},
        {"largest_integer_over_one_is_itself", "9223372036854/1=", "9223372036854"},
        {"largest_integer_over_minus_one_is_negated", "9223372036854/1n=", "-9223372036854"},
        {"ten_over_minus_three_truncates_toward_zero", "10/3n=", "-3.333333"},
        {"one_over_a_millionth_is_a_million", "1/0.000001=", "1000000"},
        {"nine_trillion_over_a_half_does_not_fit", "9000000000000/0.5=", "ERR"},
        {"twenty_million_times_a_half_is_ten_million", "20000000*0.5=", "10000000"},
        {"a_half_times_twenty_million_is_ten_million", "0.5*20000000=", "10000000"},
        {"two_and_a_half_times_minus_four_is_minus_ten", "2.5*4n=", "-10"},
        {"a_million_and_a_half_squared_is_exact", "1000000.5*1000000.5=", "1000001000000.25"},
        {"largest_integer_times_one_is_itself", "9223372036854*1=", "9223372036854"},
        {"largest_integer_times_just_over_one_does_not_fit", "9223372036854*1.000001=", "ERR"},
        {"ten_million_times_ten_billion_does_not_fit", "10000000*10000000000=", "ERR"},
        {"a_product_too_long_for_the_display_says_err", "1234567890123*1.000001=", "ERR"},
        // The same arithmetic behind '%' (lhs x pct / 100), sqr and sqrt.
        {"fifty_percent_of_nine_trillion_is_4_5_trillion", "9000000000000*50%", "4500000000000"},
        {"two_hundred_percent_of_nine_trillion_does_not_fit", "9000000000000*200%", "ERR"},
        {"square_of_a_million_and_a_half_is_exact", "1000000.5x", "1000001000000.25"},
        {"square_root_of_two_is_1_414213", "2q", "1.414213"},
        {"square_root_of_ten_million_is_3162_27766", "10000000q", "3162.27766"},
        {"square_root_of_the_largest_integer_is_3037000_499975", "9223372036854q", "3037000.499975"},
        {"square_root_of_zero_is_zero", "0q", "0"},
        {"square_root_of_a_millionth_is_a_thousandth", "0.000001q", "0.001"},
    };
    Check(sums);
}

// An operand past the fixed-point range (about 9.2e12) is an error for '!' and
// '~' as it is for '+'; it must not be read as 0.
void TestOperandTooLargeForTheCalculator()
{
    const Sum sums[] = {
        {"five_factorial_is_120", "5!", "120"},
        {"not_seven_is_minus_eight", "7~", "-8"},
        {"sixteen_nines_plus_is_err", "9999999999999999+", "ERR"},
        {"sixteen_nines_factorial_is_err_not_1", "9999999999999999!", "ERR"},
        {"not_sixteen_nines_is_err_not_minus_1", "9999999999999999~", "ERR"},
    };
    Check(sums);
}

// The memory keys and the sign key read the same entry. One the calculator
// cannot hold is an error for them too, and the memory keeps its value: C
// clears the error, not the memory, so MR then recalls what was there before.
void TestMemoryKeysOnAnOperandTooLarge()
{
    const Sum sums[] = {
        {"store_of_sixteen_nines_is_err", "9999999999999999s", "ERR"},
        {"m_plus_of_sixteen_nines_is_err", "9999999999999999a", "ERR"},
        {"m_minus_of_sixteen_nines_is_err", "9999999999999999b", "ERR"},
        {"negated_sixteen_nines_is_err", "9999999999999999n", "ERR"},
        {"store_of_a_fraction_just_past_the_range_is_err", "9223372036854.8s", "ERR"},
        {"store_of_the_largest_integer_is_recalled", "9223372036854sCm", "9223372036854"},
        {"memory_is_still_5_after_store_of_sixteen_nines", "5sC9999999999999999sCm", "5"},
        {"memory_is_still_5_after_m_plus_of_sixteen_nines", "5sC9999999999999999aCm", "5"},
        {"memory_is_still_5_after_m_minus_of_sixteen_nines", "5sC9999999999999999bCm", "5"},
    };
    Check(sums);
}

// The HEX / BIN / OCT band under the display reads the same integer; for an
// entry the calculator cannot hold it has to be told, or it shows 0x0.
template <class Flag> void ExpectIntegerReadReportsOverflow(Flag* overflow)
{
    if constexpr (requires { ReadDisplayAsI64(overflow); })
    {
        (void)Type("9999999999999999");
        (void)ReadDisplayAsI64(overflow);
        EXPECT_TRUE(*overflow);
        (void)Type("12");
        EXPECT_EQ(ReadDisplayAsI64(overflow), 12);
        EXPECT_FALSE(*overflow);
    }
    else
    {
        std::printf("radix_band_is_told_when_the_entry_does_not_fit: ReadDisplayAsI64 cannot report it\n");
        EXPECT_TRUE(false);
    }
}

// The two ends of the i64 range, where negating or re-scaling overflows. The
// sanitizer stops the test on the undefined operation.
void TestSignedLimits()
{
    const Sum sums[] = {
        {"not_9223372036853_is_minus_9223372036854", "9223372036853~", "-9223372036854"},
        {"not_minus_9223372036854_is_9223372036853", "9223372036854n~", "9223372036853"},
        {"a_difference_of_exactly_int64_min_is_too_long_to_show", "9223372036854.7n-0.075808=", "ERR"},
        {"recalling_a_memory_of_int64_min_is_too_long_to_show", "9223372036854.7nsC0.075808bm", "ERR"},
        {"not_9223372036854_does_not_fit", "9223372036854~", "ERR"},
    };
    Check(sums);
}

// Seeded random key strings, every key the calculator accepts: the sanitizers
// see no overflow and the display stays inside its buffer.
void TestRandomKeyStrings()
{
    const char keys[] = "0123456789999999...+-*/=eE%n_\bmslabqxy!r&|^<>~cC";
    duetos::u64 x = 0x2545F4914F6CDD1Dull;
    for (int run = 0; run < 4000; ++run)
    {
        HandleMemClear();
        HandleClear();
        for (int i = 0; i < 200; ++i)
        {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            DispatchKeyCore(keys[x % (sizeof(keys) - 1)]);
            (void)ReadDisplayAsI64();
            EXPECT_TRUE(g_state.display_len <= kDisplayCap && g_state.display[g_state.display_len] == '\0');
        }
    }
}

#if defined(__SIZEOF_INT128__)
__extension__ typedef __int128 Wide;

// MulDivTrunc against the compiler's 128-bit arithmetic, on the i64 limits and
// on operands of every magnitude.
void TestMulDivAgainstWideArithmetic()
{
    static constexpr duetos::i64 kMax = INT64_MAX;
    static constexpr duetos::i64 kMin = INT64_MIN;
    const duetos::i64 edges[] = {
        0,          1,           -1,   2,        -2,   999999,   1000000,  -1000000,      1000001,
        0xFFFFFFFF, 0x100000000, kMax, kMax - 1, kMin, kMin + 1, kMin / 2, 9223372036854, 100000000};
    duetos::u64 x = 0x9E3779B97F4A7C15ull;
    auto next = [&x]
    {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return static_cast<duetos::i64>(x) >> (x % 63u);
    };
    duetos::u32 wrong = 0;
    auto one = [&wrong](duetos::i64 a, duetos::i64 b, duetos::i64 d)
    {
        if (d == 0)
            return;
        // |a * b| <= 2^126, so the reference cannot overflow.
        const Wide want = static_cast<Wide>(a) * static_cast<Wide>(b) / static_cast<Wide>(d);
        const bool fits = want >= static_cast<Wide>(kMin) && want <= static_cast<Wide>(kMax);
        duetos::i64 got = 0;
        const bool ok = MulDivTrunc(a, b, d, &got);
        wrong += (ok != fits || (ok && static_cast<Wide>(got) != want)) ? 1u : 0u;
    };
    for (const duetos::i64 a : edges)
        for (const duetos::i64 b : edges)
            for (const duetos::i64 d : edges)
                one(a, b, d);
    for (int i = 0; i < 200000; ++i)
    {
        const duetos::i64 a = next();
        const duetos::i64 b = next();
        one(a, b, next());
    }
    EXPECT_EQ(wrong, 0u);
}

// floor(sqrt(v * 10^6)) on both sides of the point where v * 10^6 stops fitting.
void TestFixedSqrt()
{
    constexpr duetos::i64 kEdge = INT64_MAX / 1000000;
    for (const duetos::i64 v :
         {duetos::i64{0}, duetos::i64{1}, kEdge - 1, kEdge, kEdge + 1, kEdge + 2, duetos::i64{1} << 50, kEdge * 1000,
          static_cast<duetos::i64>(INT64_MAX) - 1, static_cast<duetos::i64>(INT64_MAX)})
    {
        const Wide n = static_cast<Wide>(v) * 1000000;
        const Wide r = FixedSqrt(v);
        EXPECT_TRUE(r >= 0 && r * r <= n && (r + 1) * (r + 1) > n);
    }
}
#endif

} // namespace

int main()
{
    TestProductsAndQuotients();
    TestOperandTooLargeForTheCalculator();
    TestMemoryKeysOnAnOperandTooLarge();
    bool overflow = false;
    ExpectIntegerReadReportsOverflow(&overflow);
    TestSignedLimits();
    TestRandomKeyStrings();
#if defined(__SIZEOF_INT128__)
    TestMulDivAgainstWideArithmetic();
    TestFixedSqrt();
#endif
    return duetos_host_test::finish_main("calculator_keys");
}
