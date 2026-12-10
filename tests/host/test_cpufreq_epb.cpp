// Hosted ASan + UBSan tests for kernel/arch/x86_64/cpufreq_epb.h
// (IA32_ENERGY_PERF_BIAS 0x1B0 decode / reserved-bit-preserving splice /
// CPUID.06H:ECX[3] gate / sysfs-style energy_perf_bias parsing).

#include "arch/x86_64/cpufreq_epb.h"
#include "host_test_helper.h"

#include <cstring>

using namespace duetos;
using namespace duetos::arch::cpufreq_epb;

namespace
{

static_assert(EpbSupported(1u << 3));
static_assert(!EpbSupported(0u));
static_assert(!EpbSupported(~(1u << 3)));
static_assert(EpbFromMsr(0xFFFF'FFFF'FFFF'FFF7ULL) == 7u);
static_assert(EpbWithValue(0u, 15u) == 15u);

void TestDecodeAndSplice()
{
    EXPECT_EQ(EpbFromMsr(0x0ULL), 0u);
    EXPECT_EQ(EpbFromMsr(0x1236ULL), 6u);
    // Reserved 63:4 preserved, field replaced.
    EXPECT_EQ(EpbWithValue(0xDEAD'BEEF'0000'1235ULL, 8u), 0xDEAD'BEEF'0000'1238ULL);
    EXPECT_EQ(EpbWithValue(0xFFFF'FFFF'FFFF'FFFFULL, 0u), 0xFFFF'FFFF'FFFF'FFF0ULL);
    for (u32 v = 0; v <= kEpbMax; ++v)
        EXPECT_EQ(EpbFromMsr(EpbWithValue(0xABCD'0000'0000'00A0ULL, static_cast<u8>(v))), v);
    // Over-range input never carries into reserved bits.
    EXPECT_EQ(EpbWithValue(0x0ULL, 0x1Fu) & ~kEpbFieldMask, 0x0ULL);
}

void TestParse()
{
    u8 v = 0xAA;
    EXPECT_TRUE(EpbParse("performance", &v));
    EXPECT_EQ(v, 0u);
    EXPECT_TRUE(EpbParse("balance-performance", &v));
    EXPECT_EQ(v, 4u);
    EXPECT_TRUE(EpbParse("normal", &v));
    EXPECT_EQ(v, 6u);
    EXPECT_TRUE(EpbParse("balance-power", &v));
    EXPECT_EQ(v, 8u);
    EXPECT_TRUE(EpbParse("power", &v));
    EXPECT_EQ(v, 15u);
    EXPECT_TRUE(EpbParse("0", &v));
    EXPECT_EQ(v, 0u);
    EXPECT_TRUE(EpbParse("15", &v));
    EXPECT_EQ(v, 15u);
    EXPECT_TRUE(EpbParse("07", &v));
    EXPECT_EQ(v, 7u);

    v = 0x55;
    EXPECT_FALSE(EpbParse("16", &v));
    EXPECT_FALSE(EpbParse("99", &v));
    EXPECT_FALSE(EpbParse("100", &v));
    EXPECT_FALSE(EpbParse("-1", &v));
    EXPECT_FALSE(EpbParse("+1", &v));
    EXPECT_FALSE(EpbParse("", &v));
    EXPECT_FALSE(EpbParse(nullptr, &v));
    EXPECT_FALSE(EpbParse("powersave", &v));
    EXPECT_FALSE(EpbParse("Performance", &v));
    EXPECT_FALSE(EpbParse("power ", &v));
    EXPECT_FALSE(EpbParse("1x", &v));
    EXPECT_EQ(v, 0x55u); // untouched on failure
    EXPECT_FALSE(EpbParse("5", nullptr));
}

void TestNames()
{
    EXPECT_STREQ(EpbName(0u), "performance");
    EXPECT_STREQ(EpbName(4u), "balance-performance");
    EXPECT_STREQ(EpbName(6u), "normal");
    EXPECT_STREQ(EpbName(8u), "balance-power");
    EXPECT_STREQ(EpbName(15u), "power");
    EXPECT_TRUE(EpbName(5u) == nullptr);
    // Every name round-trips through the parser.
    for (u32 i = 0; i <= kEpbMax; ++i)
    {
        const char* n = EpbName(static_cast<u8>(i));
        if (n == nullptr)
            continue;
        u8 back = 0xFF;
        EXPECT_TRUE(EpbParse(n, &back));
        EXPECT_EQ(back, i);
    }
}

} // namespace

int main()
{
    TestDecodeAndSplice();
    TestParse();
    TestNames();
    return duetos_host_test::finish_main("cpufreq_epb");
}
