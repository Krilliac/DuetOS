// Deep-pass wave 2, lane w2g: image guard enforcement (A-S8) and
// block_unsigned (A-S9).
//
// A-S8: the guard booted in Advisory, where a Deny verdict is logged and
// the image loads anyway. GuardResolveBootMode / GuardGateDecision
// (security/guard_boot_policy.h, the code guard.cpp runs) must make the
// boot default refuse a Deny verdict, and keep Advisory only as an
// explicit operator choice.
//
// A-S9: block_unsigned was satisfied by any in-bounds certificate table
// (8 junk bytes were enough). With no Authenticode verifier in the tree,
// it must fail closed.
#include "host_test_helper.h"
#include "security/guard_boot_policy.h"
#include "security/guard_mitigations.h"
#include "util/types.h"

#include <cstring>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security;

namespace
{

void Le16(std::vector<u8>& b, size_t off, u16 v)
{
    b[off] = static_cast<u8>(v & 0xFFu);
    b[off + 1] = static_cast<u8>(v >> 8);
}

void Le32(std::vector<u8>& b, size_t off, u32 v)
{
    for (int i = 0; i < 4; ++i)
        b[off + static_cast<size_t>(i)] = static_cast<u8>((v >> (8 * i)) & 0xFFu);
}

// Minimal valid PE32+ with one section; optional junk certificate table.
std::vector<u8> MakePe(bool cert_table)
{
    std::vector<u8> pe(1024u, 0u);
    pe[0] = 'M';
    pe[1] = 'Z';
    constexpr size_t kPeOff = 0x40u;
    Le32(pe, 0x3Cu, static_cast<u32>(kPeOff));
    pe[kPeOff] = 'P';
    pe[kPeOff + 1] = 'E';
    Le16(pe, kPeOff + 6u, 1u);    // NumberOfSections
    Le16(pe, kPeOff + 20u, 240u); // SizeOfOptionalHeader
    constexpr size_t kOpt = kPeOff + 24u;
    Le16(pe, kOpt, kPeOptHdr64Magic);
    Le32(pe, kOpt + 60u, 0x200u); // SizeOfHeaders
    Le16(pe, kOpt + 70u, static_cast<u16>(kImageDllCharacteristicsDynamicBase | kImageDllCharacteristicsNxCompat));
    Le32(pe, kOpt + 108u, 16u); // NumberOfRvaAndSizes
    if (cert_table)
    {
        Le32(pe, kOpt + 112u + kPeDataDirSecurity * 8u, 0x380u); // file offset
        Le32(pe, kOpt + 112u + kPeDataDirSecurity * 8u + 4u, 0x20u);
        // 32 bytes of junk where a WIN_CERTIFICATE + PKCS#7 blob would go.
        for (size_t i = 0; i < 0x20u; ++i)
            pe[0x380u + i] = static_cast<u8>(0xA5u ^ i);
    }
    constexpr size_t kSec = kOpt + 240u;
    Le32(pe, kSec + 8u, 0x200u);
    Le32(pe, kSec + 12u, 0x1000u);
    Le32(pe, kSec + 16u, 0x180u);
    Le32(pe, kSec + 20u, 0x200u);
    Le32(pe, kSec + 36u, kPeScnMemExecute);
    return pe;
}

void TestBlockUnsignedFailsClosed()
{
    ImageMitigationPolicy sig_only = ImageMitigationPolicy::Permissive();
    sig_only.block_unsigned = true;

    const auto with_table = MakePe(/*cert_table=*/true);
    const PeMitigationInfo info = ExtractPeMitigationInfo(with_table.data(), with_table.size());
    EXPECT_TRUE(info.valid);
    const MitigationEvalResult r = EvaluatePeMitigations(info, sig_only);
    EXPECT_FALSE(r.compliant);
    EXPECT_EQ(r.violation_mask, static_cast<u32>(kViolationUnsigned));
    EXPECT_EQ(r.violation_count, 1u);

    const auto no_table = MakePe(/*cert_table=*/false);
    const MitigationEvalResult r2 =
        EvaluatePeMitigations(ExtractPeMitigationInfo(no_table.data(), no_table.size()), sig_only);
    EXPECT_FALSE(r2.compliant);
    EXPECT_EQ(r2.violation_mask, static_cast<u32>(kViolationUnsigned));

    // Without block_unsigned the same images are fine.
    EXPECT_TRUE(EvaluatePeMitigations(info, ImageMitigationPolicy::Permissive()).compliant);
}

void TestBootModeResolution()
{
    // Default: Enforce, whatever else is on the line.
    EXPECT_TRUE(GuardResolveBootMode(nullptr).mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("").mode == Mode::Enforce);
    const GuardBootModeResolution smoke = GuardResolveBootMode("boot=desktop smoke=pe-hello autologin=1");
    EXPECT_TRUE(smoke.mode == Mode::Enforce);
    EXPECT_TRUE(smoke.source == GuardBootModeSource::Default);
    // guard-allow= is a different key.
    EXPECT_TRUE(GuardResolveBootMode("guard-allow=00ff").mode == Mode::Enforce);

    // Explicit operator Advisory is kept.
    const GuardBootModeResolution adv = GuardResolveBootMode("boot=desktop guard=advisory");
    EXPECT_TRUE(adv.mode == Mode::Advisory);
    EXPECT_TRUE(adv.source == GuardBootModeSource::OperatorCmdline);
    EXPECT_TRUE(GuardResolveBootMode("\tguard=advisory\t").mode == Mode::Advisory);

    // Last token wins; unknown values never weaken.
    EXPECT_TRUE(GuardResolveBootMode("guard=advisory guard=enforce").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("guard=enforce guard=advisory").mode == Mode::Advisory);
    const GuardBootModeResolution bad = GuardResolveBootMode("guard=off");
    EXPECT_TRUE(bad.mode == Mode::Enforce);
    EXPECT_TRUE(bad.source == GuardBootModeSource::RejectedCmdline);
    EXPECT_TRUE(GuardResolveBootMode("guard=advisoryx").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("guard=").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("xguard=advisory").mode == Mode::Enforce);
}

void TestGateDecisionTable()
{
    const Mode boot_default = GuardResolveBootMode("").mode;
    // The finding: a Deny verdict under the boot default must not load.
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, boot_default, false) == GateAction::Prompt);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, boot_default, true) == GateAction::Prompt);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, boot_default, false) == GateAction::Prompt);
    // Kernel-embedded bytes: a heuristic Warn is not prompted.
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, boot_default, true) == GateAction::Allow);
    EXPECT_TRUE(GuardGateDecision(Verdict::Allow, boot_default, false) == GateAction::Allow);

    // Operator Advisory keeps the old log-and-allow behaviour.
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, Mode::Advisory, false) == GateAction::AllowAdvisory);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, Mode::Advisory, false) == GateAction::Allow);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, Mode::Off, false) == GateAction::Allow);

    // Garbage values fail closed.
    EXPECT_TRUE(GuardGateDecision(static_cast<Verdict>(7), Mode::Enforce, false) == GateAction::Deny);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, static_cast<Mode>(9), false) == GateAction::Deny);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, static_cast<Mode>(9), true) == GateAction::Deny);
}

void TestBytesWithin()
{
    static u8 region[64];
    const u8* lo = region;
    const u8* hi = region + sizeof(region);
    EXPECT_TRUE(GuardBytesWithin(region, 64u, lo, hi));
    EXPECT_TRUE(GuardBytesWithin(region + 10, 54u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 10, 55u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region, 0u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(nullptr, 4u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 64, 1u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 1, ~0ULL, lo, hi)); // no wrap-around
    EXPECT_FALSE(GuardBytesWithin(region, 4u, hi, lo));        // inverted bounds
}

} // namespace

// Mythos review: the guard prompt reads raw PS/2 + COM1. Only an admin
// session with the login gate down may answer; allow needs y/a + Enter
// after the prompt settled; typed-ahead keys never approve.
void TestPromptAuthorityAndKeys()
{
    using duetos::security::GuardPromptAuthorized;
    using duetos::security::GuardPromptKeys;
    using duetos::security::PromptKeyResult;

    EXPECT_TRUE(GuardPromptAuthorized(true, true, false));
    EXPECT_FALSE(GuardPromptAuthorized(false, false, false)); // no session
    EXPECT_FALSE(GuardPromptAuthorized(true, false, false));  // non-admin
    EXPECT_FALSE(GuardPromptAuthorized(true, true, true));    // lock screen / login gate
    EXPECT_FALSE(GuardPromptAuthorized(false, true, false));

    // Typed-ahead 'y' + Enter before the prompt settled: ignored.
    {
        GuardPromptKeys k{};
        EXPECT_TRUE(k.Feed('y', false) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', false) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', true) == PromptKeyResult::Pending); // nothing armed
    }
    // A lone 'y' after settling does not approve; Enter confirms.
    {
        GuardPromptKeys k{};
        EXPECT_TRUE(k.Feed('y', true) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed(0, true) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', true) == PromptKeyResult::AllowOnce);
    }
    // 'a' + Enter: allow always. Any other key in between disarms.
    {
        GuardPromptKeys k{};
        EXPECT_TRUE(k.Feed('a', true) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\r', true) == PromptKeyResult::AllowAlways);
        EXPECT_TRUE(k.Feed('y', true) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('x', true) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', true) == PromptKeyResult::Pending);
    }
    // 'n' denies immediately, settled or not.
    {
        GuardPromptKeys k{};
        EXPECT_TRUE(k.Feed('n', false) == PromptKeyResult::Deny);
        EXPECT_TRUE(k.Feed('N', true) == PromptKeyResult::Deny);
    }
}

int main()
{
    TestBlockUnsignedFailsClosed();
    TestBootModeResolution();
    TestGateDecisionTable();
    TestBytesWithin();
    TestPromptAuthorityAndKeys();
    return ::duetos_host_test::finish_main("tests/host/test_w2g_guard_policy.cpp");
}
