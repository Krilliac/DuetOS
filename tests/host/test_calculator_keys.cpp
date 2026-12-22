// The calculator by its keys: every sum is typed as a user types it and the
// display is compared. The evaluation core and the key dispatch are cut from
// kernel/apps/calculator.cpp by tests/host/CMakeLists.txt, so the numbers go
// through the shipped parser, arithmetic and formatter.

#include "host_test_helper.h"

#include "apps/calculator.h"

#include <cstring>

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

} // namespace

int main()
{
    TestProductsAndQuotients();
    return duetos_host_test::finish_main("calculator_keys");
}
