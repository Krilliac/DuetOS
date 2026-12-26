/*
 * Hosted unit test for kernel/util/soft_double: binary64 in integer code.
 *
 * The host's own double is the reference. Arithmetic, conversions and both
 * text directions must match it bit for bit, over random operands of every
 * magnitude (subnormals, zeros, infinities and NaN included) and over the
 * values next to each rounding edge. Elementary functions may differ from the
 * C library by one unit in the last place, because that library is not exact.
 */

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "util/soft_double.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char* message)
{
    std::fprintf(stderr, "FAIL: panic: %s\n", message);
    std::exit(1);
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::core;

int g_failures = 0;
int g_checks = 0;

double D(Sf64 x)
{
    double d;
    std::memcpy(&d, &x.bits, sizeof(d));
    return d;
}
Sf64 S(double d)
{
    Sf64 x{};
    std::memcpy(&x.bits, &d, sizeof(d));
    return x;
}

void Fail(const char* what, Sf64 a, Sf64 b, Sf64 got, double want)
{
    if (++g_failures <= 40)
        std::fprintf(stderr, "FAIL: %s(%.17g, %.17g) = %.17g, want %.17g\n", what, D(a), D(b), D(got), want);
}

void Same(const char* what, Sf64 a, Sf64 b, Sf64 got, double want)
{
    ++g_checks;
    const bool ok = std::isnan(want) ? got.bits == kSf64NaN.bits : got.bits == S(want).bits;
    if (!ok)
        Fail(what, a, b, got, want);
}

// At most `ulps` apart.
void Near(const char* what, Sf64 a, Sf64 b, Sf64 got, double want, u64 ulps = 1)
{
    ++g_checks;
    if (std::isnan(want))
    {
        if (got.bits != kSf64NaN.bits)
            Fail(what, a, b, got, want);
        return;
    }
    const u64 w = S(want).bits;
    const u64 diff = got.bits > w ? got.bits - w : w - got.bits;
    if (diff > ulps)
        Fail(what, a, b, got, want);
}

u64 g_seed = 0x9E3779B97F4A7C15ULL;
u64 Rand()
{
    g_seed ^= g_seed << 13;
    g_seed ^= g_seed >> 7;
    g_seed ^= g_seed << 17;
    return g_seed * 0x2545F4914F6CDD1DULL;
}

constexpr u64 kEdges[] = {
    0x0000000000000000ULL, 0x0000000000000001ULL, 0x0000000000000002ULL, 0x000FFFFFFFFFFFFFULL, 0x0010000000000000ULL,
    0x0010000000000001ULL, 0x001FFFFFFFFFFFFFULL, 0x0020000000000000ULL, 0x3CA0000000000000ULL, 0x3FDFFFFFFFFFFFFFULL,
    0x3FE0000000000000ULL, 0x3FEFFFFFFFFFFFFFULL, 0x3FF0000000000000ULL, 0x3FF0000000000001ULL, 0x3FF8000000000000ULL,
    0x4000000000000000ULL, 0x4008000000000000ULL, 0x4014000000000000ULL, 0x4024000000000000ULL, 0x41DFFFFFFFC00000ULL,
    0x41E0000000000000ULL, 0x41F0000000000000ULL, 0x4330000000000000ULL, 0x4330000000000001ULL, 0x433FFFFFFFFFFFFFULL,
    0x4340000000000000ULL, 0x43DFFFFFFFFFFFFFULL, 0x43E0000000000000ULL, 0x43F0000000000000ULL, 0x7FE0000000000000ULL,
    0x7FEFFFFFFFFFFFFFULL, 0x7FF0000000000000ULL, 0x7FF0000000000001ULL, 0x7FF8000000000000ULL, 0x7FFFFFFFFFFFFFFFULL,
};
constexpr u32 kEdgeCount = sizeof(kEdges) / sizeof(kEdges[0]);

// Every kind of operand, not just uniform bit patterns.
Sf64 AnyValue()
{
    const u64 r = Rand();
    switch (r % 6)
    {
    case 0:
        return {kEdges[(r >> 8) % kEdgeCount] ^ ((r >> 7 & 1) << 63)};
    case 1:
        return {(Rand() & 0x800FFFFFFFFFFFFFULL) | ((r >> 8) % 3) << 52}; // subnormal or nearly
    case 2:
        return S(static_cast<double>(static_cast<i64>(Rand()) >> ((r >> 8) % 64)));
    case 3: // near 1, few bits set
        return {(Rand() & Rand() & Rand() & 0x800FFFFFFFFFFFFFULL) | (1000 + (r >> 8) % 60) << 52};
    default:
        return {Rand()};
    }
}

void CheckArithmetic(Sf64 a, Sf64 b)
{
    const double x = D(a), y = D(b);
    Same("add", a, b, Sf64Add(a, b), x + y);
    Same("sub", a, b, Sf64Sub(a, b), x - y);
    Same("mul", a, b, Sf64Mul(a, b), x * y);
    Same("div", a, b, Sf64Div(a, b), x / y);
    Same("rem", a, b, Sf64Rem(a, b), std::fmod(x, y));
    Same("sqrt", a, b, Sf64Sqrt(a), std::sqrt(x));
    Same("trunc", a, b, Sf64Trunc(a), std::trunc(x));
    Same("floor", a, b, Sf64Floor(a), std::floor(x));
    Same("ceil", a, b, Sf64Ceil(a), std::ceil(x));
    const double fl = std::floor(x);
    double rounded = std::isfinite(x) && x - fl >= 0.5 ? fl + 1 : fl;
    if (rounded == 0 && std::signbit(x))
        rounded = -0.0;
    Same("round", a, b, Sf64RoundHalfUp(a), rounded);
    ++g_checks;
    if (Sf64LessThan(a, b) != (x < y) || Sf64Equal(a, b) != (x == y))
        Fail("compare", a, b, a, 0);
    ++g_checks;
    const i64 asInt = Sf64ToI64(a);
    const bool fits = x > -9223372036854775808.0 && x < 9223372036854775808.0;
    const i64 wantInt =
        fits ? static_cast<i64>(x) : (std::isnan(x) ? 0 : (x < 0 ? -9223372036854775807LL - 1 : 9223372036854775807LL));
    if (asInt != wantInt)
        Fail("toi64", a, b, a, static_cast<double>(wantInt));
    ++g_checks;
    double wrapped = std::isfinite(x) ? std::fmod(std::trunc(x), 4294967296.0) : 0;
    if (wrapped < 0)
        wrapped += 4294967296.0;
    if (Sf64ToU32Wrap(a) != static_cast<u32>(wrapped))
        Fail("tou32", a, b, a, wrapped);
}

void CheckFromInt(u64 v)
{
    Same("fromu64", kSf64Zero, kSf64Zero, Sf64FromU64(v), static_cast<double>(v));
    Same("fromi64", kSf64Zero, kSf64Zero, Sf64FromI64(static_cast<i64>(v)), static_cast<double>(static_cast<i64>(v)));
}

void CheckFunctions(Sf64 a, Sf64 b)
{
    const double x = D(a), y = D(b);
    Near("exp", a, b, Sf64Exp(a), std::exp(x));
    Near("log", a, b, Sf64Log(a), std::log(x));
    Near("log2", a, b, Sf64Log2(a), std::log2(x));
    Near("log10", a, b, Sf64Log10(a), std::log10(x), 2);
    // glibc's double cbrt is up to 4 units off; its 80-bit one rounds to within one.
    Near("cbrt", a, b, Sf64Cbrt(a), static_cast<double>(std::cbrt(static_cast<long double>(x))));
    Near("sin", a, b, Sf64Sin(a), std::sin(x));
    Near("cos", a, b, Sf64Cos(a), std::cos(x));
    Near("tan", a, b, Sf64Tan(a), std::tan(x));
    // C gives 1 for 1 ** NaN and (+-1) ** infinity, ECMA-262 NaN. Anything ** 0
    // is 1 in both, but glibc answers NaN for a signaling NaN, which
    // ECMA-262 does not tell apart.
    const bool differs = (std::isnan(y) || (std::isinf(y) && std::fabs(x) == 1.0));
    Near("pow", a, b, Sf64Pow(a, b), differs ? std::nan("") : (y == 0 ? 1.0 : std::pow(x, y)));
}

void CheckText(Sf64 a)
{
    a = Sf64Abs(a);
    if (!Sf64IsFinite(a) || Sf64IsZero(a))
        return;
    char got[kSf64ShortestMax];
    i32 point = 0;
    const u32 n = Sf64ShortestDigits(a, got, point);
    char want[64];
    const auto end = std::to_chars(want, want + sizeof(want), D(a), std::chars_format::scientific);
    std::string digits;
    const char* p = want;
    for (; p != end.ptr && *p != 'e'; ++p)
        if (*p != '.')
            digits += *p;
    const int exp = std::atoi(std::string(p + 1, static_cast<const char*>(end.ptr)).c_str());
    ++g_checks;
    if (std::string(got, n) != digits || point != exp + 1)
    {
        if (++g_failures <= 40)
            std::fprintf(stderr, "FAIL: shortest %.17g: %.*s point %d, want %s point %d\n", D(a), static_cast<int>(n),
                         got, point, digits.c_str(), exp + 1);
    }
    Same("reparse", a, a, Sf64FromDecimal(got, n, point - static_cast<i64>(n)), D(a));
}

void CheckParse(const char* digits, i64 exp10)
{
    const std::string full = std::string(digits) + "e" + std::to_string(exp10);
    const double want = std::strtod(full.c_str(), nullptr);
    const Sf64 got = Sf64FromDecimal(digits, static_cast<u32>(std::strlen(digits)), exp10);
    ++g_checks;
    if (got.bits != S(want).bits && ++g_failures <= 40)
        std::fprintf(stderr, "FAIL: parse %.60s..e%lld = %.17g, want %.17g\n", digits, static_cast<long long>(exp10),
                     D(got), want);
}

// The exact decimal text of the midpoint between `a` and the next number up,
// then the same text one unit lower and higher in its last digit.
void CheckMidpoint(Sf64 a)
{
    a = Sf64Abs(a);
    if (a.bits >= 0x7FEFFFFFFFFFFFFFULL)
        return;
    const long double mid = (static_cast<long double>(D(a)) + static_cast<long double>(D(Sf64{a.bits + 1}))) / 2;
    char text[1300];
    std::snprintf(text, sizeof(text), "%.1100Lf", mid);
    CheckParse(text, 0);
    std::string s = text;
    while (s.back() == '0')
        s.pop_back();
    if (s.back() == '.')
        s.pop_back();
    CheckParse((s + (s.find('.') == std::string::npos ? ".0001" : "0001")).c_str(), 0);
    if (s.back() > '0' && s.back() <= '9')
    {
        --s.back();
        CheckParse((s + (s.find('.') == std::string::npos ? "" : "9999")).c_str(), 0);
    }
}

void CheckRounded(Sf64 a, u32 count)
{
    a = Sf64Abs(a);
    if (!Sf64IsFinite(a) || Sf64IsZero(a))
        return;
    char want[1600];
    // printf rounds an exact tie to even and this function up, so ties are not
    // compared here; test_web_js_numbers.cpp has them.
    char exact[1600];
    std::snprintf(exact, sizeof(exact), "%.1100e", D(a));
    char got[200];
    i32 point = 0;
    const u32 n = Sf64RoundedDigits(a, false, count, got, sizeof(got), point);
    std::snprintf(want, sizeof(want), "%.*e", static_cast<int>(count) - 1, D(a));
    std::string digits;
    const char* p = want;
    for (; *p != 'e'; ++p)
        if (*p != '.')
            digits += *p;
    const char* tail = exact + 2 + (count - 1); // after "d." and count - 1 digits
    const bool tie = tail[0] == '5' && std::strspn(tail + 1, "0") == std::strcspn(tail + 1, "e");
    ++g_checks;
    if (!tie && (n != count || std::string(got, n) != digits || point != std::atoi(p + 1) + 1))
        if (++g_failures <= 40)
            std::fprintf(stderr, "FAIL: rounded %.17g to %u: %.*s point %d, want %s\n", D(a), count,
                         static_cast<int>(n), got, point, want);
}

void CheckFixed(Sf64 a, u32 places)
{
    a = Sf64Abs(a);
    if (!Sf64IsFinite(a) || Sf64IsZero(a) || D(a) >= 1e30)
        return;
    char exact[1300], want[200], got[200];
    std::snprintf(exact, sizeof(exact), "%.1100f", D(a));
    const char* tail = std::strchr(exact, '.') + 1 + places;
    if (tail[0] == '5' && std::strspn(tail + 1, "0") == std::strlen(tail + 1))
        return; // a tie, see CheckRounded
    i32 point = 0;
    const u32 n = Sf64RoundedDigits(a, true, places, got, sizeof(got), point);
    std::string text;
    for (i32 i = point < 1 ? 0 : point - 1; i >= 0; --i)
        text += (n != 0 && point - 1 - i >= 0 && point > 0) ? got[point - 1 - i] : '0';
    if (point <= 0 || n == 0)
        text = "0";
    if (places != 0)
        text += '.';
    for (u32 k = 0; k < places; ++k)
    {
        const i64 at = static_cast<i64>(point) + k;
        text += (n != 0 && at >= 0 && at < n) ? got[at] : '0';
    }
    std::snprintf(want, sizeof(want), "%.*f", static_cast<int>(places), D(a));
    ++g_checks;
    if (text != want && ++g_failures <= 40)
        std::fprintf(stderr, "FAIL: fixed %.17g to %u places: %s, want %s\n", D(a), places, text.c_str(), want);
}

void CheckLongInput()
{
    // 5000 digits: the value is decided by the very last one.
    std::string s = "9007199254740993"; // halfway between two numbers
    s += "." + std::string(5000, '0');
    CheckParse(s.c_str(), 0);
    s.back() = '1';
    CheckParse(s.c_str(), 0);
    CheckParse(("0." + std::string(4000, '0') + "123").c_str(), 4001);
    CheckParse((std::string(3000, '7')).c_str(), -2990);
    CheckParse((std::string(400, '9')).c_str(), 0);
    CheckParse("0000000000000000000000000000000.0000000000", 5);
    CheckParse("1", 9000000000000000000LL);
    CheckParse("1", -9000000000000000000LL);
    CheckParse("0", 9000000000000000000LL);
}

} // namespace

int main()
{
    for (u64 a : kEdges)
        for (u64 b : kEdges)
            for (u32 signs = 0; signs < 4; ++signs)
            {
                const Sf64 x{a ^ (static_cast<u64>(signs & 1) << 63)}, y{b ^ (static_cast<u64>(signs >> 1) << 63)};
                CheckArithmetic(x, y);
                CheckFunctions(x, y);
            }
    for (u32 i = 0; i < 300000; ++i)
        CheckArithmetic(AnyValue(), AnyValue());
    for (u32 i = 0; i < 100000; ++i)
        CheckFromInt(Rand() >> (i % 64));
    for (u32 i = 0; i < 60000; ++i)
    {
        CheckFunctions(AnyValue(), AnyValue());
        // Results in the finite range: x in (0, 16), y in (-40, 40).
        const double x = static_cast<double>(Rand() >> 11) * 0x1p-49;
        const double y = static_cast<double>(static_cast<i64>(Rand()) >> 11) * 0x1p-47;
        CheckFunctions(S(x), S(y));
        CheckFunctions(S(1.0 + (y * 1e-9)), S(x * 1e9));
    }
    for (u32 i = 0; i < 200000; ++i)
        CheckText(AnyValue());
    for (int e = -1074; e <= 1023; ++e) // powers of two: uneven gaps
        CheckText(S(std::ldexp(1.0, e)));
    for (int e = -323; e <= 308; ++e)
    {
        const double p = std::strtod(("1e" + std::to_string(e)).c_str(), nullptr);
        CheckText(S(p));
        CheckText(Sf64{S(p).bits + 1});
        CheckText(Sf64{S(p).bits - 1});
        CheckParse("1", e);
        CheckParse("17976931348623157", e - 16);
    }
    for (u32 i = 0; i < 200000; ++i)
    {
        char text[32];
        std::snprintf(text, sizeof(text), "%llu", static_cast<unsigned long long>(Rand() >> (i % 60)));
        CheckParse(text, static_cast<i64>(Rand() % 700) - 360);
    }
    for (u32 i = 0; i < 400; ++i)
        CheckMidpoint(AnyValue());
    for (u64 bits : kEdges)
        CheckMidpoint(Sf64{bits});
    CheckLongInput();
    for (u32 i = 0; i < 6000; ++i)
    {
        CheckRounded(AnyValue(), 1 + static_cast<u32>(Rand() % 110));
        CheckFixed(S(static_cast<double>(Rand() >> 11) * std::ldexp(1.0, -static_cast<int>(Rand() % 90))),
                   static_cast<u32>(Rand() % 101));
    }
    Sf64SelfTest();

    std::printf("[test_soft_double] %s (%d checks, %d failures)\n", g_failures ? "FAIL" : "PASS", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
