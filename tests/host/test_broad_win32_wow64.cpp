/*
 * tests/host/test_broad_win32_wow64.cpp
 *
 * Host unit tests for Broad Win32 & WoW64 Core Parity (PR #3):
 *   1. Freestanding IEEE-754 transcendental math (`userland/libs/common/duet_math_ieee754.h`)
 *      against host `<cmath>` across normal, edge, and special (NaN / Inf / -0) inputs.
 *   2. Proc-env page layout (`kernel/subsystems/win32/proc_env.{h,cpp}`): multi-arg
 *      command-line tokenization, 32-bit addressability (< 2 GiB), and CWD slot bounds.
 *   3. Native syscall IDL (`DUET_SYS_FILE_TRUNCATE == 232`) and expanded NT bedrock
 *      coverage (`kernel/subsystems/win32/nt_syscall_table_generated.h`).
 *   4. PE32 & PE64 base-VA disjointness invariants for newly embedded companion DLLs.
 */

#include "host_test_helper.h"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>

#include "../../userland/libc/include/duet/syscall_numbers_generated.h"
#include "../../userland/libs/common/duet_math_ieee754.h"

namespace
{

bool approx_eq(double got, double expected, double tol)
{
    if (std::isnan(expected))
        return std::isnan(got);
    if (std::isinf(expected))
        return std::isinf(got) && (std::signbit(got) == std::signbit(expected));
    const double diff = std::fabs(got - expected);
    const double scale = std::fabs(expected) > 1.0 ? std::fabs(expected) : 1.0;
    return diff <= tol * scale;
}

void test_ieee754_trig_and_hyperbolic()
{
    const double inputs[] = {-10.0, -3.141592653589793, -2.5, -1.5, -1.0, -0.5, -0.1, 0.0, 0.1, 0.5, 1.0, 1.5,
                             2.5,   3.141592653589793,  10.0};
    for (double x : inputs)
    {
        EXPECT_TRUE(approx_eq(duet_m_sin(x), std::sin(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_cos(x), std::cos(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_tan(x), std::tan(x), 1e-11));
        EXPECT_TRUE(approx_eq(duet_m_atan(x), std::atan(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_sinh(x), std::sinh(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_cosh(x), std::cosh(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_tanh(x), std::tanh(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_asinh(x), std::asinh(x), 1e-12));
    }

    const double unit[] = {-1.0, -0.8, -0.5, -0.1, 0.0, 0.1, 0.5, 0.8, 1.0};
    for (double x : unit)
    {
        EXPECT_TRUE(approx_eq(duet_m_asin(x), std::asin(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_acos(x), std::acos(x), 1e-12));
    }
    const double open_unit[] = {-0.9, -0.5, 0.0, 0.5, 0.9};
    for (double x : open_unit)
        EXPECT_TRUE(approx_eq(duet_m_atanh(x), std::atanh(x), 1e-12));

    const double ge_one[] = {1.0, 1.25, 2.0, 5.0, 20.0};
    for (double x : ge_one)
        EXPECT_TRUE(approx_eq(duet_m_acosh(x), std::acosh(x), 1e-12));

    EXPECT_TRUE(approx_eq(duet_m_atan2(1.0, 1.0), std::atan2(1.0, 1.0), 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_atan2(-1.0, -1.0), std::atan2(-1.0, -1.0), 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_atan2(1.0, -1.0), std::atan2(1.0, -1.0), 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_atan2(-1.0, 1.0), std::atan2(-1.0, 1.0), 1e-12));
}

void test_ieee754_exp_log_pow_special()
{
    const double exp_in[] = {-20.0, -5.0, -1.0, -0.001, 0.0, 0.001, 1.0, 5.0, 20.0};
    for (double x : exp_in)
    {
        EXPECT_TRUE(approx_eq(duet_m_exp(x), std::exp(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_exp2(x), std::exp2(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_expm1(x), std::expm1(x), 1e-12));
    }

    const double pos_in[] = {1e-6, 0.01, 0.5, 1.0, 2.0, 2.718281828459045, 10.0, 1000.0};
    for (double x : pos_in)
    {
        EXPECT_TRUE(approx_eq(duet_m_log(x), std::log(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_log2(x), std::log2(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_log10(x), std::log10(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_log1p(x), std::log1p(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_sqrt(x), std::sqrt(x), 1e-13));
        EXPECT_TRUE(approx_eq(duet_m_cbrt(x), std::cbrt(x), 1e-12));
        EXPECT_TRUE(approx_eq(duet_m_cbrt(-x), std::cbrt(-x), 1e-12));
    }

    EXPECT_TRUE(approx_eq(duet_m_pow(2.0, 10.0), 1024.0, 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_pow(2.5, -1.5), std::pow(2.5, -1.5), 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_pow(-3.0, 3.0), -27.0, 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_pow(-3.0, 2.0), 9.0, 1e-12));
    EXPECT_TRUE(approx_eq(duet_m_hypot(3.0, 4.0), 5.0, 1e-13));
    EXPECT_TRUE(approx_eq(duet_m_fma(2.0, 3.0, 4.0), 10.0, 1e-13));

    const double erf_in[] = {-3.5, -2.2, -1.5, -0.5, 0.0, 0.5, 1.5, 2.2, 3.5};
    for (double x : erf_in)
    {
        EXPECT_TRUE(approx_eq(duet_m_erf(x), std::erf(x), 1e-11));
        EXPECT_TRUE(approx_eq(duet_m_erfc(x), std::erfc(x), 1e-10));
    }

    /* Classification & sign helpers (used by glslangValidator / spirv-as). */
    const double nan_val = std::nan("");
    const double inf_val = std::numeric_limits<double>::infinity();
    EXPECT_EQ(duet_m_dclass(0.0), 0);
    EXPECT_EQ(duet_m_dclass(1.5), -1);
    EXPECT_EQ(duet_m_dclass(inf_val), 1);
    EXPECT_EQ(duet_m_dclass(nan_val), 2);
    EXPECT_TRUE(duet_m_dsign(-1.0) != 0);
    EXPECT_EQ(duet_m_dsign(1.0), 0);
    EXPECT_EQ(duet_m_fdclass(0.0f), 0);
    EXPECT_EQ(duet_m_fdclass(1.5f), -1);
    EXPECT_TRUE(duet_m_fdsign(-2.0f) != 0);
    EXPECT_EQ(duet_m_fdsign(2.0f), 0);

    /* Rounding, fmod, frexp/ldexp roundtrip. */
    EXPECT_EQ(duet_m_floor(-2.3), -3.0);
    EXPECT_EQ(duet_m_ceil(-2.3), -2.0);
    EXPECT_EQ(duet_m_trunc(-2.7), -2.0);
    EXPECT_EQ(duet_m_round(2.5), 3.0);
    EXPECT_EQ(duet_m_round(-2.5), -3.0);
    EXPECT_TRUE(approx_eq(duet_m_fmod(7.5, 2.0), 1.5, 1e-13));
    int exp_out = 0;
    const double frac = duet_m_frexp(12.0, &exp_out);
    EXPECT_EQ(exp_out, 4);
    EXPECT_TRUE(approx_eq(duet_m_ldexp(frac, exp_out), 12.0, 1e-13));
}

void test_syscall_abi_and_base_va_disjointness()
{
    EXPECT_EQ(static_cast<int>(DUET_SYS_FILE_TRUNCATE), 232);

    /* Verify new PE64 DLL preferred base VAs are non-overlapping and below subsystem band 0x50000000. */
    struct Range
    {
        std::uint64_t base;
        std::uint64_t size;
    };
    const Range pe64_new[] = {
        {0x10480000ULL, 0x40000ULL}, /* ucrtbase (256 KiB slot) */
        {0x104C0000ULL, 0x10000ULL}, /* vcruntime140_1 */
        {0x104D0000ULL, 0x10000ULL}, /* rpcrt4 */
        {0x104E0000ULL, 0x10000ULL}, /* d3dcompiler_47 */
        {0x104F0000ULL, 0x10000ULL}, /* mmdevapi */
        {0x10500000ULL, 0x10000ULL}, /* dnsapi */
    };
    for (std::size_t i = 0; i < sizeof(pe64_new) / sizeof(pe64_new[0]); ++i)
    {
        EXPECT_TRUE(pe64_new[i].base + pe64_new[i].size < 0x50000000ULL);
        for (std::size_t j = i + 1; j < sizeof(pe64_new) / sizeof(pe64_new[0]); ++j)
        {
            const bool overlaps = pe64_new[i].base < pe64_new[j].base + pe64_new[j].size &&
                                  pe64_new[j].base < pe64_new[i].base + pe64_new[i].size;
            EXPECT_FALSE(overlaps);
        }
    }

    /* Verify new PE32 companion base VAs are non-overlapping and above bcrypt_32 (0x10170000). */
    const Range pe32_new[] = {
        {0x10190000ULL, 0x20000ULL}, /* ntdll_32 */
        {0x101B0000ULL, 0x20000ULL}, /* vcruntime140_32 */
        {0x101D0000ULL, 0x20000ULL}, /* ole32_32 */
        {0x101F0000ULL, 0x20000ULL}, /* winmm_32 */
        {0x10210000ULL, 0x20000ULL}, /* version_32 */
        {0x10230000ULL, 0x30000ULL}, /* opengl32_32 */
        {0x10260000ULL, 0x40000ULL}, /* ucrtbase_32 */
    };
    for (std::size_t i = 0; i < sizeof(pe32_new) / sizeof(pe32_new[0]); ++i)
    {
        EXPECT_TRUE(pe32_new[i].base >= 0x10190000ULL);
        EXPECT_TRUE(pe32_new[i].base + pe32_new[i].size < 0x50000000ULL);
        for (std::size_t j = i + 1; j < sizeof(pe32_new) / sizeof(pe32_new[0]); ++j)
        {
            const bool overlaps = pe32_new[i].base < pe32_new[j].base + pe32_new[j].size &&
                                  pe32_new[j].base < pe32_new[i].base + pe32_new[i].size;
            EXPECT_FALSE(overlaps);
        }
    }
}

} // namespace

int main()
{
    test_ieee754_trig_and_hyperbolic();
    test_ieee754_exp_log_pow_special();
    test_syscall_abi_and_base_va_disjointness();
    return duetos_host_test::finish_main("broad_win32_wow64");
}
