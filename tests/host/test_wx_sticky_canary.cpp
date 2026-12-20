// SPDX-License-Identifier: MIT
//
// Host tests for Phase 3 hardening (`sec/wx-sticky-canary-hardening`):
//   - Sticky `kPageUserEverWritable` W^X policy (`kernel/mm/address_space.{h,cpp}`,
//     `kernel/subsystems/linux/syscall_mm.cpp`) blocking direct W->X and two-step
//     RW->RO->RX bypasses while preserving clean RX->RO->RX transitions.
//   - Early single-CPU CSPRNG stack canary mixer + boot wiring invariants
//     (`kernel/security/stack_canary.{h,cpp}`, `kernel/core/boot_bringup.cpp`).
//   - Boot PD[0] `.text` guard + CPUID leaf-7 guard (`kernel/mm/paging.cpp`)
//     and CET enable planner / probe ordering (`kernel/arch/x86_64/cet.{h,cpp}`).

#include "host_test_helper.h"

#include "arch/x86_64/cet.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "security/stack_canary.h"

#include <bit>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace
{

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::string ExtractFunctionBlock(const std::string& src, const std::string& signature_needle)
{
    const std::size_t sig = src.find(signature_needle);
    EXPECT_TRUE(sig != std::string::npos);
    if (sig == std::string::npos)
    {
        return {};
    }
    const std::size_t open = src.find('{', sig);
    EXPECT_TRUE(open != std::string::npos);
    if (open == std::string::npos)
    {
        return {};
    }
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i)
    {
        if (src[i] == '{')
        {
            ++depth;
        }
        else if (src[i] == '}')
        {
            --depth;
            if (depth == 0)
            {
                return src.substr(sig, i - sig + 1);
            }
        }
    }
    EXPECT_TRUE(false);
    return {};
}

// Compute the exact inverse of SplitMix64 finalizer so tests can construct the
// pre-mask input that collides with kCanaryBootSeed and prove the fallback guard
// rejects emitting kCanaryBootSeed.
constexpr duetos::u64 InvertSplitMix64(duetos::u64 out) noexcept
{
    constexpr duetos::u64 kInvMul2 = 0x319642B2D24D8EC3ULL; // modular inverse mod 2^64 of 0x94D049BB133111EB
    constexpr duetos::u64 kInvMul1 = 0x96DE1B173F119089ULL; // modular inverse mod 2^64 of 0xBF58476D1CE4E5B9
    duetos::u64 z = out;
    z ^= z >> 31U;
    z ^= z >> 62U;
    z *= kInvMul2;
    z ^= z >> 27U;
    z ^= z >> 54U;
    z *= kInvMul1;
    z ^= z >> 30U;
    z ^= z >> 60U;
    return z;
}

constexpr duetos::u64 kRxFlags = duetos::mm::kPagePresent | duetos::mm::kPageUser;
constexpr duetos::u64 kRoNxFlags = duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageNoExecute;
constexpr duetos::u64 kRwNxFlags =
    duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;

void TestStickyEverWritableWxPolicy()
{
    using namespace duetos::mm;
    using duetos::u64;

    // Bit 9 must sit strictly inside x86-64 AVL bits without colliding with
    // architectural PTE permission bits or physical frame address bits [12..51].
    constexpr u64 kFrameAddrMask = 0x000FFFFFFFFFF000ULL;
    EXPECT_EQ(kPageUserEverWritable, (1ULL << 9));
    EXPECT_EQ(kPageUserEverWritable & kFrameAddrMask, 0ULL);
    EXPECT_EQ(kPageUserEverWritable & (kPagePresent | kPageWritable | kPageUser | kPageWriteThru | kPageCacheDisable |
                                       kPageAccessed | kPageDirty | kPageHugeOrPat | kPageGlobal | kPageNoExecute),
              0ULL);

    // 1. Fresh RW+NX mapping stamps sticky ever_writable.
    const u64 mapped_rw = UserPteStickyFlagsForMap(kRwNxFlags) | kPagePresent;
    EXPECT_TRUE(UserPteEverWritable(mapped_rw));
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(mapped_rw, kRxFlags));

    // 2. Two-step bypass attempt: RW+NX -> RO+NX -> RX.
    //    Downgrade clears kPageWritable, keeps NX, and MUST retain kPageUserEverWritable.
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(mapped_rw, kRoNxFlags));
    const u64 downgraded_ro = UserPteMergedFlagsForProtect(mapped_rw, kRoNxFlags) | kPagePresent;
    EXPECT_EQ(downgraded_ro & kPageWritable, 0ULL);
    EXPECT_NE(downgraded_ro & kPageNoExecute, 0ULL);
    EXPECT_NE(downgraded_ro & kPageUserEverWritable, 0ULL);
    EXPECT_TRUE(UserPteEverWritable(downgraded_ro));
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(downgraded_ro, kRxFlags));

    // 3. RO(clean) -> RW+NX -> RO+NX -> RX laundering attempt must fail on final step.
    const u64 mapped_clean_ro = UserPteStickyFlagsForMap(kRoNxFlags) | kPagePresent;
    EXPECT_FALSE(UserPteEverWritable(mapped_clean_ro));
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(mapped_clean_ro, kRwNxFlags));
    const u64 promoted_rw = UserPteMergedFlagsForProtect(mapped_clean_ro, kRwNxFlags) | kPagePresent;
    EXPECT_NE(promoted_rw & kPageUserEverWritable, 0ULL);
    const u64 re_downgraded_ro = UserPteMergedFlagsForProtect(promoted_rw, kRoNxFlags) | kPagePresent;
    EXPECT_NE(re_downgraded_ro & kPageUserEverWritable, 0ULL);
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(re_downgraded_ro, kRxFlags));

    // 4. Legitimate never-writable code page: RX -> RO+NX -> RX must succeed cleanly.
    const u64 mapped_rx = UserPteStickyFlagsForMap(kRxFlags) | kPagePresent;
    EXPECT_FALSE(UserPteEverWritable(mapped_rx));
    EXPECT_EQ(mapped_rx & kPageUserEverWritable, 0ULL);
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(mapped_rx, kRoNxFlags));
    const u64 rx_to_ro = UserPteMergedFlagsForProtect(mapped_rx, kRoNxFlags) | kPagePresent;
    EXPECT_EQ(rx_to_ro & kPageUserEverWritable, 0ULL);
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(rx_to_ro, kRxFlags));
    const u64 ro_back_to_rx = UserPteMergedFlagsForProtect(rx_to_ro, kRxFlags) | kPagePresent;
    EXPECT_EQ(ro_back_to_rx & kPageNoExecute, 0ULL);
    EXPECT_EQ(ro_back_to_rx & kPageWritable, 0ULL);
    EXPECT_EQ(ro_back_to_rx & kPageUserEverWritable, 0ULL);

    // 5. Executable-to-writable permanently locks out returning to RX.
    EXPECT_FALSE(UserProtectGrantsExecOnEverWritable(mapped_rx, kRwNxFlags));
    const u64 rx_to_rw = UserPteMergedFlagsForProtect(mapped_rx, kRwNxFlags) | kPagePresent;
    EXPECT_TRUE(UserPteEverWritable(rx_to_rw));
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(rx_to_rw, kRxFlags));
    const u64 rx_rw_ro = UserPteMergedFlagsForProtect(rx_to_rw, kRoNxFlags) | kPagePresent;
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(rx_rw_ro, kRxFlags));
}

void TestCanaryEntropyMixer()
{
    using namespace duetos::core;

    constexpr int kTscSamples = 64;
    duetos::u64 prev = MixCanaryEntropy(0ULL, 0ULL);
    EXPECT_NE(prev, 0ULL);
    EXPECT_NE(prev, kCanaryBootSeed);
    EXPECT_NE(prev & 0xFFULL, 0ULL);
    EXPECT_EQ(prev & 1ULL, 1ULL);

    // Sequential low-entropy RDTSC values must produce high-diffusion distinct cookies.
    for (int i = 1; i < kTscSamples; ++i)
    {
        const duetos::u64 next = MixCanaryEntropy(0ULL, static_cast<duetos::u64>(i));
        EXPECT_NE(next, 0ULL);
        EXPECT_NE(next, kCanaryBootSeed);
        EXPECT_NE(next, prev);
        EXPECT_NE(next & 0xFFULL, 0ULL);
        const int hamming = std::popcount(next ^ prev);
        EXPECT_TRUE(hamming >= 16);
        prev = next;
    }

    // Single-bit flips in CSPRNG input must strongly avalanche even at fixed TSC=0.
    const duetos::u64 base_csprng = MixCanaryEntropy(0ULL, 12345ULL);
    for (unsigned bit = 0; bit < 64U; ++bit)
    {
        const duetos::u64 flipped = MixCanaryEntropy(1ULL << bit, 12345ULL);
        EXPECT_NE(flipped, 0ULL);
        EXPECT_NE(flipped, kCanaryBootSeed);
        EXPECT_NE(flipped, base_csprng);
        EXPECT_NE(flipped & 0xFFULL, 0ULL);
    }

    // Adversarially hit the SplitMix64 preimage that outputs kCanaryBootSeed before
    // the explicit guard; MixCanaryEntropy must still avoid emitting kCanaryBootSeed.
    const duetos::u64 z_target = InvertSplitMix64(kCanaryBootSeed);
    const duetos::u64 preimage_primary = z_target ^ 0xBF58476D1CE4E5B9ULL;
    const duetos::u64 guarded = MixCanaryEntropy(preimage_primary, 0ULL);
    EXPECT_NE(guarded, kCanaryBootSeed);
    EXPECT_NE(guarded, 0ULL);
    EXPECT_NE(guarded & 0xFFULL, 0ULL);
}

void TestCetEnablePlanMatrix()
{
    using namespace duetos::arch;
    using duetos::u64;

    constexpr u64 kValidSsp = 0xFFFF800000201000ULL;

    // 1. Neither CET-SS nor CET-IBT present in CPUID.
    {
        CetStatus st{};
        const auto plan = CetComputeEnablePlan(st, kValidSsp, kCetCr0WpBit, true);
        EXPECT_FALSE(plan.should_enable);
        EXPECT_EQ(plan.reason, CetPlanReason::kUnsupportedSilicon);
        EXPECT_EQ(plan.s_cet, 0ULL);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }

    // 2. CET advertised in silicon, but CR0.WP is 0 -> setting CR4.CET would #GP(0).
    {
        CetStatus st{};
        st.ss_supported = true;
        st.ibt_supported = true;
        const auto plan = CetComputeEnablePlan(st, kValidSsp, 0ULL, true);
        EXPECT_FALSE(plan.should_enable);
        EXPECT_EQ(plan.reason, CetPlanReason::kCr0WpDisabled);
        EXPECT_EQ(plan.s_cet, 0ULL);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }

    // 3. IBT supported without DUETOS_KERNEL_HAS_ENDBR and no SS -> must skip CR4.CET!
    {
        CetStatus st{};
        st.ibt_supported = true;
        const auto plan = CetComputeEnablePlan(st, 0ULL, kCetCr0WpBit, false);
        EXPECT_FALSE(plan.should_enable);
        EXPECT_EQ(plan.reason, CetPlanReason::kNothingToEnable);
        EXPECT_EQ(plan.s_cet, 0ULL);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }

    // 4. SS supported, but kernel_ssp_top is 0 / unaligned / user-half -> never arm SH_STK_EN!
    {
        CetStatus st{};
        st.ss_supported = true;
        for (u64 bad_ssp : {0ULL, 0xFFFF800000201004ULL, 0x00007FFFFFFFE000ULL, 0xFFFF7FFFFFFFFFF8ULL})
        {
            const auto plan = CetComputeEnablePlan(st, bad_ssp, kCetCr0WpBit, false);
            EXPECT_FALSE(plan.should_enable);
            EXPECT_FALSE(plan.enable_ss);
            EXPECT_FALSE(plan.set_pl0_ssp);
            EXPECT_EQ(plan.s_cet, 0ULL);
            EXPECT_EQ(plan.reason, CetPlanReason::kNothingToEnable);
        }
    }

    // 5. SS supported with valid higher-half aligned SSP, without ENDBR.
    {
        CetStatus st{};
        st.ss_supported = true;
        st.ibt_supported = true;
        const auto plan = CetComputeEnablePlan(st, kValidSsp, kCetCr0WpBit, false);
        EXPECT_TRUE(plan.should_enable);
        EXPECT_TRUE(plan.enable_ss);
        EXPECT_TRUE(plan.set_pl0_ssp);
        EXPECT_FALSE(plan.enable_ibt);
        EXPECT_EQ(plan.s_cet, kCetMsrShStkEnBit | kCetMsrWrShStkBit);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }

    // 6. IBT supported with ENDBR compiled in -> kernel IBT armed, user CET left 0.
    {
        CetStatus st{};
        st.ibt_supported = true;
        const auto plan = CetComputeEnablePlan(st, 0ULL, kCetCr0WpBit, true);
        EXPECT_TRUE(plan.should_enable);
        EXPECT_FALSE(plan.enable_ss);
        EXPECT_FALSE(plan.set_pl0_ssp);
        EXPECT_TRUE(plan.enable_ibt);
        EXPECT_EQ(plan.s_cet, kCetMsrEndbrEnBit | kCetMsrNoTrackEnBit);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }

    // 7. Full SS + IBT + ENDBR + valid SSP.
    {
        CetStatus st{};
        st.ss_supported = true;
        st.ibt_supported = true;
        const auto plan = CetComputeEnablePlan(st, kValidSsp, kCetCr0WpBit, true);
        EXPECT_TRUE(plan.should_enable);
        EXPECT_TRUE(plan.enable_ss);
        EXPECT_TRUE(plan.enable_ibt);
        EXPECT_TRUE(plan.set_pl0_ssp);
        EXPECT_EQ(plan.s_cet, kCetMsrShStkEnBit | kCetMsrWrShStkBit | kCetMsrEndbrEnBit | kCetMsrNoTrackEnBit);
        EXPECT_EQ(plan.u_cet, 0ULL);
    }
}

void TestHardeningSourceContracts()
{
    // 1. Sticky ever_writable enforced across AddressSpaceProtectUserPage /
    //    AddressSpaceProtectUserPageNoAccess (via ProtectOwnedUserLeaf) & DoMprotect.
    {
        const std::string as_cpp = ReadRepoFile("kernel/mm/address_space.cpp");
        const std::string prot_fn = ExtractFunctionBlock(as_cpp, "bool AddressSpaceProtectUserPage(");
        const std::string prot_noacc_fn = ExtractFunctionBlock(as_cpp, "bool AddressSpaceProtectUserPageNoAccess(");
        const std::string leaf_fn = ExtractFunctionBlock(as_cpp, "bool ProtectOwnedUserLeaf(");
        EXPECT_TRUE(prot_fn.find("ProtectOwnedUserLeaf(") != std::string::npos);
        EXPECT_TRUE(prot_noacc_fn.find("ProtectOwnedUserLeaf(") != std::string::npos);
        EXPECT_TRUE(leaf_fn.find("UserProtectGrantsExecOnEverWritable") != std::string::npos);
        EXPECT_TRUE(leaf_fn.find("UserPteMergedFlagsForProtect") != std::string::npos);

        const std::string mm_sc = ReadRepoFile("kernel/subsystems/linux/syscall_mm.cpp");
        const std::string domprotect = ExtractFunctionBlock(mm_sc, "i64 DoMprotect(");
        EXPECT_TRUE(domprotect.find("UserPteEverWritable(pte)") != std::string::npos);
    }

    // 2. Early CSPRNG canary rotation at top of BootBringupEarly with no_stack_protector.
    {
        const std::string boot_cpp = ReadRepoFile("kernel/core/boot_bringup.cpp");
        const std::size_t fn_pos = boot_cpp.find("void BootBringupEarly(");
        EXPECT_TRUE(fn_pos != std::string::npos);
        if (fn_pos != std::string::npos)
        {
            const std::size_t prefix_start = fn_pos > 120 ? fn_pos - 120 : 0;
            const std::string attr_prefix = boot_cpp.substr(prefix_start, fn_pos - prefix_start);
            EXPECT_TRUE(attr_prefix.find("no_stack_protector") != std::string::npos);
            EXPECT_TRUE(attr_prefix.find("noinline") != std::string::npos);
        }

        const std::string early_fn = ExtractFunctionBlock(boot_cpp, "void BootBringupEarly(");
        const std::size_t rand_pos = early_fn.find("RandomizeStackCanary()");
        const std::size_t serial_pos = early_fn.find("SerialInit()");
        EXPECT_TRUE(rand_pos != std::string::npos);
        EXPECT_TRUE(serial_pos != std::string::npos);
        EXPECT_TRUE(rand_pos < serial_pos);
        EXPECT_TRUE(early_fn.find("StackCanaryEntropySourceName()") != std::string::npos);
        // Never print raw __stack_chk_guard cookie value to serial/logs.
        EXPECT_TRUE(early_fn.find("__stack_chk_guard") == std::string::npos);

        const std::string canary_cpp = ReadRepoFile("kernel/security/stack_canary.cpp");
        const std::string rand_fn = ExtractFunctionBlock(canary_cpp, "RandomizeStackCanary()");
        EXPECT_TRUE(rand_fn.find("arch::TscRead") == std::string::npos);
        EXPECT_TRUE(rand_fn.find("MixCanaryEntropy") != std::string::npos);
        EXPECT_TRUE(rand_fn.find("__ATOMIC_RELEASE") != std::string::npos);
    }

    // 3. Paging hardening: ReadCpuidLeaf7_0 checks max_leaf < 7; InstallBootStackGuard skips .text.
    {
        const std::string paging = ReadRepoFile("kernel/mm/paging.cpp");
        const std::string leaf7 = ExtractFunctionBlock(paging, "inline void ReadCpuidLeaf7_0(");
        EXPECT_TRUE(leaf7.find("max_leaf < 7") != std::string::npos);

        const std::string guard = ExtractFunctionBlock(paging, "void InstallBootStackGuard(");
        EXPECT_TRUE(guard.find("va >= text_start && va < text_end") != std::string::npos);
    }

    // 4. CET safety: acquire/release g_done publication, WriteCr4 memory clobber, safe MSR ordering.
    {
        const std::string cet = ReadRepoFile("kernel/arch/x86_64/cet.cpp");
        const std::string probe = ExtractFunctionBlock(cet, "void CetProbe()");
        EXPECT_TRUE(probe.find("__ATOMIC_ACQUIRE") != std::string::npos);
        EXPECT_TRUE(probe.find("__ATOMIC_RELEASE") != std::string::npos);
        EXPECT_TRUE(probe.find("g_cet = probed") < probe.rfind("__ATOMIC_RELEASE"));

        const std::string wcr4 = ExtractFunctionBlock(cet, "void WriteCr4(");
        EXPECT_TRUE(wcr4.find("\"memory\"") != std::string::npos);

        const std::string enable = ExtractFunctionBlock(cet, "void CetEnable(");
        const std::size_t ssp_pos = enable.find("CetSetPl0Ssp(");
        const std::size_t msr_pos = enable.find("CetEnableMsrs(");
        const std::size_t cr4_pos = enable.find("WriteCr4(");
        EXPECT_TRUE(enable.find("CetComputeEnablePlan(") != std::string::npos);
        EXPECT_TRUE(ssp_pos != std::string::npos && msr_pos != std::string::npos && cr4_pos != std::string::npos);
        EXPECT_TRUE(ssp_pos < msr_pos);
        EXPECT_TRUE(msr_pos < cr4_pos);
    }
}

} // namespace

int main()
{
    TestStickyEverWritableWxPolicy();
    TestCanaryEntropyMixer();
    TestCetEnablePlanMatrix();
    TestHardeningSourceContracts();
    return ::duetos_host_test::finish_main("test_wx_sticky_canary");
}
