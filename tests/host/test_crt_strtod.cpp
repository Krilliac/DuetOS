// The text-to-double conversion shared by the DuetOS CRT DLLs, compared bit
// for bit with the host C library, which rounds correctly.
#include "host_test_helper.h"
#include "userland/libs/common/duet_strtod.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{

int g_reported = 0;

uint64_t Bits(double v)
{
    uint64_t b = 0;
    std::memcpy(&b, &v, sizeof(b));
    return b;
}

uint32_t Bits(float v)
{
    uint32_t b = 0;
    std::memcpy(&b, &v, sizeof(b));
    return b;
}

// 1 when value and consumed length match the host's strtod and strtof.
bool Matches(const std::string& text)
{
    char* want_end = nullptr;
    char* got_end = nullptr;
    const double want = std::strtod(text.c_str(), &want_end);
    const double got = duet_strtod(text.c_str(), &got_end, nullptr);
    char* want_fend = nullptr;
    char* got_fend = nullptr;
    const float fwant = std::strtof(text.c_str(), &want_fend);
    const float fgot = duet_strtof(text.c_str(), &got_fend, nullptr);
    const bool ok =
        Bits(want) == Bits(got) && want_end == got_end && Bits(fwant) == Bits(fgot) && want_fend == got_fend;
    if (!ok && g_reported++ < 12)
        std::fprintf(stderr, "  \"%.80s\": want %a/%a, got %a/%a\n", text.c_str(), want, static_cast<double>(fwant),
                     got, static_cast<double>(fgot));
    return ok;
}

void TestTwoDecimalValues()
{
    int bad = 0;
    for (int i = 0; i < 1000; ++i)
    {
        char text[16];
        std::snprintf(text, sizeof(text), "%d.%02d", i / 100, i % 100);
        bad += Matches(text) ? 0 : 1;
    }
    EXPECT_EQ(bad, 0);
}

void TestEdgeValues()
{
    const char* const cases[] = {
        "0",
        "-0",
        "0.0e999999",
        "0.3",
        "0.7",
        "0.01",
        "1e-310",
        "4.9e-324",
        "4.9406564584124654e-324",
        "2.4703282292062327e-324",
        "2.4703282292062328e-324",
        "2.2250738585072011e-308",
        "2.2250738585072014e-308",
        "1.7976931348623157e308",
        "1.7976931348623158e308",
        "1.7976931348623159e308",
        "1e309",
        "-1e400",
        "1e-400",
        "1e99999999999999999999",
        "1e-99999999999999999999",
        "9007199254740993",
        "9007199254740995",
        "1.00000000000000011102230246251565404236316680908203125",
        "1.00000000000000011102230246251565404236316680908203126",
        // Directly rounded to float differs from rounding through double.
        "1.000000059604644775390625000001",
        "7.038531e-26",
        "3.4028235677973366e38",
        "1.4e-45",
        "7e-46",
        "123456789012345678901234567890e-10",
        "  \t\n+12.5",
        ".5",
        "5.",
        "1E+05",
        "inf",
        "-Infinity",
        "INFINITE",
    };
    for (const char* text : cases)
        EXPECT_TRUE(Matches(text));
    // More digits than any fixed buffer: the tail still decides the rounding.
    const std::string half = "1.00000000000000011102230246251565404236316680908203125";
    EXPECT_TRUE(Matches(half + std::string(900, '0')));
    EXPECT_TRUE(Matches(half + std::string(900, '0') + "1"));
    EXPECT_TRUE(Matches("1" + std::string(400, '0') + "e-200"));
    EXPECT_TRUE(Matches("0." + std::string(400, '0') + "17e400"));
}

// The subject sequence ends where C17 7.22.1.3 says it does.
void TestEndPointers()
{
    const char* const cases[] = {"5em", "1e+", "1e-x", "-x", ".", "-.", "", "  ", "e5", "+.e1", "12abc", "in", "nanx"};
    for (const char* text : cases)
        EXPECT_TRUE(Matches(text));
    char* end = nullptr;
    const double nan = duet_strtod("nan(123)z", &end, nullptr);
    EXPECT_TRUE(nan != nan);
    EXPECT_EQ(*end, 'z');
}

void TestRangeErrors()
{
    int range = -1;
    char* end = nullptr;
    (void)duet_strtod("1e400", &end, &range);
    EXPECT_EQ(range, 1);
    (void)duet_strtod("1e-400", &end, &range);
    EXPECT_EQ(range, 1);
    (void)duet_strtod("0e400", &end, &range);
    EXPECT_EQ(range, 0);
    (void)duet_strtod("inf", &end, &range);
    EXPECT_EQ(range, 0);
    (void)duet_strtof("1e39", &end, &range);
    EXPECT_EQ(range, 1);
}

void TestRandomRoundTrips()
{
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    auto next = [&state]
    {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state;
    };
    int bad = 0;
    for (int i = 0; i < 100000; ++i)
    {
        const uint64_t raw = next();
        double v = 0;
        std::memcpy(&v, &raw, sizeof(v));
        if (v != v || v - v != 0)
            continue;
        char text[40];
        std::snprintf(text, sizeof(text), "%.17g", v);
        bad += Matches(text) ? 0 : 1;
    }
    for (int i = 0; i < 20000; ++i)
    {
        std::string text;
        const int digits = 1 + static_cast<int>(next() % 40);
        for (int k = 0; k < digits; ++k)
            text.push_back(static_cast<char>('0' + next() % 10));
        text += "e" + std::to_string(static_cast<int>(next() % 700) - 360);
        bad += Matches(text) ? 0 : 1;
    }
    EXPECT_EQ(bad, 0);
}

// Short decimals take the one-operation path (15 digits, exponent up to 22);
// compare on both sides of each limit.
void TestExactPathLimits()
{
    const char* const cases[] = {"999999999999999e22",
                                 "999999999999999e-22",
                                 "999999999999999e23",
                                 "1e22",
                                 "1e23",
                                 "1e-22",
                                 "1e-23",
                                 "9007199254740993",
                                 "1234567890123456e-5",
                                 "-0.000000000000000000000000001",
                                 "0.000001",
                                 "-123456.789e3"};
    int bad = 0;
    for (const char* text : cases)
        bad += Matches(text) ? 0 : 1;
    uint64_t state = 0x2545F4914F6CDD1DULL;
    for (int i = 0; i < 100000; ++i)
    {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        uint64_t mantissa = state % 1000000000000000ULL;
        for (uint64_t cut = state >> 60; cut > 0; --cut) // shorter mantissas too
            mantissa /= 10;
        const std::string text =
            std::to_string(mantissa) + "e" + std::to_string(static_cast<int>((state >> 50) % 47) - 23);
        bad += Matches(text) ? 0 : 1;
    }
    EXPECT_EQ(bad, 0);
}

void TestWideInput()
{
    // Longer than the old 127-character copy.
    const std::string narrow = "0." + std::string(200, '0') + "5e200xyz";
    std::vector<unsigned short> wide(narrow.begin(), narrow.end());
    wide.push_back(0);
    unsigned short* end = nullptr;
    EXPECT_EQ(Bits(duet_wcstod(wide.data(), &end, nullptr)), Bits(std::strtod(narrow.c_str(), nullptr)));
    EXPECT_EQ(end - wide.data(), static_cast<long>(narrow.size() - 3));
    const unsigned short odd[] = {'1', 0x0660, 0};
    EXPECT_EQ(Bits(duet_wcstod(odd, &end, nullptr)), Bits(1.0));
    EXPECT_EQ(end - odd, 1L);
}

} // namespace

int main()
{
    TestTwoDecimalValues();
    TestEdgeValues();
    TestEndPointers();
    TestRangeErrors();
    TestRandomRoundTrips();
    TestExactPathLimits();
    TestWideInput();
    return duetos_host_test::finish_main("crt_strtod");
}
