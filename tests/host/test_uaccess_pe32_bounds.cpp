// SPDX-License-Identifier: MIT
//
// Host tests for PE32 vs 64-bit canonical user address-range bounds enforced
// by CopyFromUser, CopyToUser, section/VM range checks, and compat context
// validation.

#include "host_test_helper.h"

#include "mm/uaccess_bounds.h"

namespace
{

using duetos::u64;
using duetos::mm::IsUserAddressRangeForLimit;
using duetos::mm::IsUserAddressRangeForMode;
using duetos::mm::kCanonicalUserMax;
using duetos::mm::kPe32UserMax;
using duetos::mm::UserMaxAddressForMode;

void TestModeLimits()
{
    EXPECT_EQ(kPe32UserMax, 0x00000000FFFFFFFFULL);
    EXPECT_EQ(kCanonicalUserMax, 0x00007FFFFFFFFFFFULL);
    EXPECT_EQ(UserMaxAddressForMode(true), kPe32UserMax);
    EXPECT_EQ(UserMaxAddressForMode(false), kCanonicalUserMax);
}

void TestPe32ValidRanges()
{
    EXPECT_TRUE(IsUserAddressRangeForMode(0x00400000ULL, 4096, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x7FFE1000ULL, 4096, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0xFFFFFFFFULL, 1, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0xFFFFFFFCULL, 4, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x0ULL, 0x100000000ULL, true));
}

void TestPe32RejectsAbove4GiBAndBoundaryCrossing()
{
    // Strict >4 GiB base pointers (including 64-bit self-test/user VAs) fail for PE32.
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000000100000000ULL, 1, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000000100000000ULL, 4096, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000004000000000ULL, 64, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x00007FFFFFFFFFFFULL, 1, true));

    // Boundary crossing across 4 GiB must fail.
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFFULL, 2, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFCULL, 8, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFF000ULL, 0x2000, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(1ULL, 0x100000000ULL, true));

    // Overflow / wraparound attempts fail without arithmetic wrap.
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFFFFFFFFFFULL, 1, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFFFFFFFFFFULL, 16, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x80000000ULL, 0xFFFFFFFF80000000ULL, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFF80000000ULL, 8, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000800000000000ULL, 8, true));
}

void Test64BitPreservesHighUserPointersAndRejectsNonCanonical()
{
    // 64-bit native process retains full 47-bit low-half canonical range.
    EXPECT_TRUE(IsUserAddressRangeForMode(0x0000004000000000ULL, 4096, false));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x00007FFFFFFFFFFFULL, 1, false));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x00007FFFFFFFF000ULL, 0x1000, false));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x0000000100000000ULL, 4096, false));

    // Rejects canonical-hole, boundary crossing, wraparound, and kernel-half pointers.
    EXPECT_FALSE(IsUserAddressRangeForMode(0x00007FFFFFFFFFFFULL, 2, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x00007FFFFFFFF000ULL, 0x2000, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000800000000000ULL, 1, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFF800000000000ULL, 8, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFF80001000ULL, 8, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFFFFFFFFFFFFF0ULL, 32, false));
}

void TestZeroLengthAndCustomLimitSemantics()
{
    // Matches paging.h contract: zero-byte copies perform no memory access.
    EXPECT_TRUE(IsUserAddressRangeForMode(0, 0, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x100000000ULL, 0, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0xFFFFFFFF80000000ULL, 0, false));

    EXPECT_TRUE(IsUserAddressRangeForLimit(0x1000ULL, 0x1000ULL, 0x1FFFULL));
    EXPECT_FALSE(IsUserAddressRangeForLimit(0x1000ULL, 0x1001ULL, 0x1FFFULL));
}

void TestPe32CompatContextValidationPatterns()
{
    auto context_rip_rsp_valid = [](u64 rip, u64 rsp, bool is_compat) -> bool
    { return IsUserAddressRangeForMode(rip, 1, is_compat) && IsUserAddressRangeForMode(rsp, 1, is_compat); };

    EXPECT_TRUE(context_rip_rsp_valid(0x00401000ULL, 0x001FF000ULL, true));
    EXPECT_FALSE(context_rip_rsp_valid(0x0000000100001000ULL, 0x001FF000ULL, true));
    EXPECT_FALSE(context_rip_rsp_valid(0x00401000ULL, 0x0000000100001000ULL, true));
    EXPECT_FALSE(context_rip_rsp_valid(0xFFFFFFFF80001000ULL, 0x001FF000ULL, true));

    EXPECT_TRUE(context_rip_rsp_valid(0x0000004000001000ULL, 0x00007FFFEFFF0000ULL, false));
    EXPECT_FALSE(context_rip_rsp_valid(0x0000800000001000ULL, 0x00007FFFEFFF0000ULL, false));
}

} // namespace

int main()
{
    TestModeLimits();
    TestPe32ValidRanges();
    TestPe32RejectsAbove4GiBAndBoundaryCrossing();
    Test64BitPreservesHighUserPointersAndRejectsNonCanonical();
    TestZeroLengthAndCustomLimitSemantics();
    TestPe32CompatContextValidationPatterns();
    return duetos_host_test::finish_main("test_uaccess_pe32_bounds");
}
