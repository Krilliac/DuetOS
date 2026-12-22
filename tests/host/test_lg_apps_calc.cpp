// Calculator fixed-point arithmetic edges (kernel/apps/calculator.cpp).
// Lane LG-apps-screenshot-calc.
//
//   E-B40: the bitwise / shift ops re-scaled their integer result with an
//          unchecked `* kScale`, and M+ / M- used plain `+=` / `-=`: signed
//          i64 overflow (undefined behaviour, a wrapped value on screen).
//          They must trip ERR; the memory register keeps its value.
//   E-B41: IntSqrt's start value was capped at 2^31, so a radicand >= 2^62
//          (a displayed value >= 4611686.018428) came back as 2^31:
//          sqrt(9000000) showed 2147.483648.
//
// The production functions are cut from calculator.cpp by
// tests/host/CMakeLists.txt (host_kernel_function) and compiled against a
// minimal state fixture: the fields and helpers they touch, nothing else.

#include "host_test_helper.h"
#include "util/types.h"

#include <cstdint>

namespace duetos::apps::calculator
{
namespace
{

constexpr i64 kScale = 1000000; // as calculator.cpp: 10^6 fixed point

// The evaluation fields of calculator.cpp's State.
struct State
{
    i64 accumulator;
    char pending_op;
    bool has_pending;
    bool fresh_entry;
    bool error;
    i64 memory;
    bool memory_set;
};

State g_state{};

// Fixture display: the fixed-point value on screen, and what the next
// ReadDisplayAsFixed returns.
i64 g_display = 0;
bool g_display_overflow = false;

void TripErr()
{
    g_state.error = true;
}

void SetDisplayFixed(i64 v)
{
    g_display = v;
}

i64 ReadDisplayAsFixed(bool* overflow)
{
    if (overflow != nullptr)
        *overflow = g_display_overflow;
    return g_display;
}

#include "lg_calc_mul_div.inc"

#include "lg_calc_fixed_mul.inc"

#include "lg_calc_fixed_div.inc"

#include "lg_calc_apply_pending.inc"

#include "lg_calc_mem_add.inc"

#include "lg_calc_mem_sub.inc"

#include "lg_calc_int_sqrt.inc"

void Reset()
{
    g_state = State{};
    g_state.fresh_entry = true;
    g_display = 0;
    g_display_overflow = false;
}

// lhs <op> rhs on integer operands, as the keypad would run it. Returns true
// iff the op completed without ERR; `*out` is then the fixed-point result.
bool RunIntOp(i64 lhs, char op, i64 rhs, i64* out)
{
    Reset();
    g_state.accumulator = lhs * kScale;
    g_state.pending_op = op;
    g_state.has_pending = true;
    ApplyPending(rhs * kScale);
    *out = g_state.accumulator;
    return !g_state.error;
}

constexpr i64 kI64Max = INT64_MAX;
constexpr i64 kI64Min = INT64_MIN;
// Largest integer part a fixed-point i64 holds: 9223372036854.
constexpr i64 kMaxInt = kI64Max / kScale;

void TestShiftLeft()
{
    i64 r = 0;
    // In-range shifts are exact.
    EXPECT_TRUE(RunIntOp(1, '<', 4, &r));
    EXPECT_EQ(r, 16 * kScale);
    EXPECT_TRUE(RunIntOp(3, '<', 40, &r));
    EXPECT_EQ(r, (i64{3} << 40) * kScale);
    EXPECT_TRUE(RunIntOp(-5, '<', 3, &r));
    EXPECT_EQ(r, -40 * kScale);
    EXPECT_TRUE(RunIntOp(0, '<', 63, &r));
    EXPECT_EQ(r, 0);
    EXPECT_TRUE(RunIntOp(0, '<', 200, &r));
    EXPECT_EQ(r, 0);
    EXPECT_TRUE(RunIntOp(7, '<', 0, &r));
    EXPECT_EQ(r, 7 * kScale);
    // Largest power of two that still fits the fixed-point range: 2^43.
    EXPECT_TRUE(RunIntOp(1, '<', 43, &r));
    EXPECT_EQ(r, (i64{1} << 43) * kScale);

    // E-B40: 1 << 44 = 17592186044416 does not fit (max 9223372036854): the
    // re-scale overflowed i64. ERR, state cleared like every other overflow.
    EXPECT_FALSE(RunIntOp(1, '<', 44, &r));
    EXPECT_EQ(g_state.accumulator, 0);
    EXPECT_FALSE(g_state.has_pending);
    EXPECT_TRUE(g_state.fresh_entry);
    EXPECT_FALSE(RunIntOp(1, '<', 62, &r));
    EXPECT_FALSE(RunIntOp(1, '<', 63, &r));
    EXPECT_FALSE(RunIntOp(-1, '<', 63, &r));
    EXPECT_FALSE(RunIntOp(kMaxInt, '<', 1, &r));
    // Bits shifted off the top are an overflow too, not a silent small value:
    // 4 << 62 wraps to 0 and 3 << 63 to the sign bit in 64-bit arithmetic.
    EXPECT_FALSE(RunIntOp(4, '<', 62, &r));
    EXPECT_FALSE(RunIntOp(3, '<', 63, &r));
    EXPECT_FALSE(RunIntOp(1, '<', 64, &r));
    EXPECT_FALSE(RunIntOp(1, '<', 1000, &r));
    // A negative count keeps its old result (0).
    EXPECT_TRUE(RunIntOp(9, '<', -1, &r));
    EXPECT_EQ(r, 0);
}

void TestBitwiseRescale()
{
    i64 r = 0;
    EXPECT_TRUE(RunIntOp(12, '&', 10, &r));
    EXPECT_EQ(r, 8 * kScale);
    EXPECT_TRUE(RunIntOp(12, '|', 3, &r));
    EXPECT_EQ(r, 15 * kScale);
    EXPECT_TRUE(RunIntOp(12, '^', 10, &r));
    EXPECT_EQ(r, 6 * kScale);
    EXPECT_TRUE(RunIntOp(-1, '&', 255, &r));
    EXPECT_EQ(r, 255 * kScale);
    EXPECT_TRUE(RunIntOp(-16, '>', 2, &r));
    EXPECT_EQ(r, -4 * kScale);

    // Two in-range operands whose OR / XOR / AND leaves the fixed-point
    // range: 9223372036854 | 8796093022207 = 17592186044415 (2^44 - 1).
    const i64 low43 = (i64{1} << 43) - 1;
    EXPECT_FALSE(RunIntOp(kMaxInt, '|', low43, &r));
    EXPECT_EQ(g_state.accumulator, 0);
    // -9223372036854 ^ 8796093022207 is below -9223372036854.
    EXPECT_FALSE(RunIntOp(-kMaxInt, '^', low43, &r));
    // -9223372036854 & -8796093022208 = -17592186044416 (-2^44).
    EXPECT_FALSE(RunIntOp(-kMaxInt, '&', -(i64{1} << 43), &r));
}

void TestMemoryAddSub()
{
    // Ordinary M+ / M-.
    Reset();
    g_display = 50 * kScale;
    HandleMemAdd();
    EXPECT_TRUE(g_state.memory_set);
    EXPECT_EQ(g_state.memory, 50 * kScale);
    g_display = 25 * kScale;
    HandleMemAdd();
    EXPECT_EQ(g_state.memory, 75 * kScale);
    g_display = 10 * kScale;
    HandleMemSub();
    EXPECT_EQ(g_state.memory, 65 * kScale);
    EXPECT_FALSE(g_state.error);

    // Exactly reaching the limits is fine.
    Reset();
    g_state.memory = kI64Max - 5;
    g_state.memory_set = true;
    g_display = 5;
    HandleMemAdd();
    EXPECT_FALSE(g_state.error);
    EXPECT_EQ(g_state.memory, kI64Max);

    // E-B40: one past the top. ERR, and the register keeps its value.
    g_display = 1;
    HandleMemAdd();
    EXPECT_TRUE(g_state.error);
    EXPECT_EQ(g_state.memory, kI64Max);
    EXPECT_TRUE(g_state.memory_set);

    Reset();
    g_state.memory = 9000000000000 * kScale;
    g_state.memory_set = true;
    g_display = 9000000000000 * kScale;
    HandleMemAdd();
    EXPECT_TRUE(g_state.error);
    EXPECT_EQ(g_state.memory, 9000000000000 * kScale);

    Reset();
    g_state.memory = kI64Min + 5;
    g_state.memory_set = true;
    g_display = 5;
    HandleMemSub();
    EXPECT_FALSE(g_state.error);
    EXPECT_EQ(g_state.memory, kI64Min);
    g_display = 1;
    HandleMemSub();
    EXPECT_TRUE(g_state.error);
    EXPECT_EQ(g_state.memory, kI64Min);

    // M- of a negative display value past the top.
    Reset();
    g_state.memory = kI64Max;
    g_state.memory_set = true;
    g_display = -1;
    HandleMemSub();
    EXPECT_TRUE(g_state.error);
    EXPECT_EQ(g_state.memory, kI64Max);

    // An overflowing M+ on an empty register does not mark it set.
    Reset();
    g_state.memory = kI64Max;
    g_display = 1;
    HandleMemAdd();
    EXPECT_TRUE(g_state.error);
    EXPECT_FALSE(g_state.memory_set);

    // An entry the calculator cannot hold is ERR and leaves the register alone;
    // a sticky ERR is a no-op.
    Reset();
    g_display = 7;
    g_display_overflow = true;
    HandleMemAdd();
    EXPECT_FALSE(g_state.memory_set);
    EXPECT_TRUE(g_state.error);
    Reset();
    g_state.error = true;
    g_display = 7;
    HandleMemSub();
    EXPECT_FALSE(g_state.memory_set);
    EXPECT_EQ(g_state.memory, 0);
}

// floor(sqrt(v)) by definition: r*r <= v < (r+1)*(r+1). For v < 2^63 the
// root is at most 3037000499, so both squares fit u64.
void ExpectFloorSqrt(i64 v)
{
    const i64 r = IntSqrt(v);
    EXPECT_TRUE(r >= 0 && r <= 3037000499);
    if (r < 0 || r > 3037000499)
        return;
    const u64 ur = static_cast<u64>(r);
    const u64 uv = static_cast<u64>(v);
    EXPECT_TRUE(ur * ur <= uv);
    EXPECT_TRUE(uv < (ur + 1) * (ur + 1));
}

void TestIntSqrt()
{
    EXPECT_EQ(IntSqrt(-1), -1);
    EXPECT_EQ(IntSqrt(0), 0);
    EXPECT_EQ(IntSqrt(1), 1);
    EXPECT_EQ(IntSqrt(2), 1);
    EXPECT_EQ(IntSqrt(144), 12);
    EXPECT_EQ(IntSqrt(i64{144} * kScale * kScale), 12 * kScale);

    // E-B41: sqrt(9000000) = 3000. Radicand 9e18 >= 2^62.
    EXPECT_EQ(IntSqrt(i64{9000000} * kScale * kScale), 3000 * kScale);
    EXPECT_EQ(IntSqrt(i64{1} << 62), i64{1} << 31);
    EXPECT_EQ(IntSqrt((i64{1} << 62) - 1), (i64{1} << 31) - 1);
    EXPECT_EQ(IntSqrt(kI64Max), 3037000499);
    EXPECT_EQ(IntSqrt(i64{3037000499} * 3037000499), 3037000499);
    EXPECT_EQ(IntSqrt(i64{3037000499} * 3037000499 - 1), 3037000498);

    // Around every power of two and a spread of large values.
    for (int bit = 1; bit < 63; ++bit)
    {
        const i64 p = i64{1} << bit;
        ExpectFloorSqrt(p - 1);
        ExpectFloorSqrt(p);
        ExpectFloorSqrt(p + 1);
    }
    u64 x = 0x9E3779B97F4A7C15ull;
    for (int i = 0; i < 20000; ++i)
    {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        ExpectFloorSqrt(static_cast<i64>(x >> 1));            // up to 2^63 - 1
        ExpectFloorSqrt(static_cast<i64>(x >> (1 + i % 40))); // smaller magnitudes
    }
}

} // namespace
} // namespace duetos::apps::calculator

int main()
{
    using namespace duetos::apps::calculator;
    TestShiftLeft();
    TestBitwiseRescale();
    TestMemoryAddSub();
    TestIntSqrt();
    return duetos_host_test::finish_main("lg_apps_calc");
}
