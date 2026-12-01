// test_image_guard_preauth.cpp — hosted unit test for Image Guard
// boot-time pre-authorisation (`guard-allow=<sha256>[,...]`).
//
// Covers kernel/security/guard_preauth.h and kernel/security/exception_id.h:
//   ParseExactHexDigest       — exact 64-hex-char enforcement (rejects
//                               trailing garbage even at byte 64)
//   SeedAllowlistFromCmdline  — default-deny when unset, case-insensitive
//                               hex parsing, repeatable tokens, CSV lists,
//                               empty-token/empty-field rejection,
//                               path/wildcard rejection, deduplication,
//                               and bounded 256-entry cap
//   GuardPreauthAllows        — default-deny on miss or byte-less
//                               descriptor, allows matching digest, and
//                               never overrides explicit hash-denylist

#include "host_test_helper.h"
#include "security/guard_preauth.h"

#include <cstdio>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u8;
using duetos::security::CmdlineSeedStats;
using duetos::security::GuardAllowlist;
using duetos::security::GuardPreauthAllows;
using duetos::security::kImageDigestBytes;
using duetos::security::kImageDigestHexChars;
using duetos::security::kMaxGuardAllowedDigests;
using duetos::security::ParseExactHexDigest;
using duetos::security::SeedAllowlistFromCmdline;

namespace
{

const char* const kDigestLower = "b47552e397a82e2a11223344556677889900aabbccddeeff001122334455cf36";
const char* const kDigestUpper = "B47552E397A82E2A11223344556677889900AABBCCDDEEFF001122334455CF36";
const char* const kDigestMixed = "E6420b2eFD342cd736b57FE1570f04CF5d9c6Ff4dc095fAd2261Bc5a1EbdeFa8";
const char* const kDigestOther = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

void MakeDigestByte(u32 idx, u8 out[kImageDigestBytes], char hex_out[kImageDigestHexChars + 1])
{
    for (u32 i = 0; i < kImageDigestBytes; ++i)
        out[i] = 0;
    out[0] = static_cast<u8>((idx >> 8) & 0xFFu);
    out[1] = static_cast<u8>(idx & 0xFFu);
    out[2] = 0x5Au;
    duetos::security::FormatHexDigest(out, hex_out);
    hex_out[kImageDigestHexChars] = '\0';
}

void TestUnsetAndDefaultDeny()
{
    GuardAllowlist list;
    const CmdlineSeedStats s1 = SeedAllowlistFromCmdline(nullptr, list);
    EXPECT_EQ(s1.installed, 0u);
    EXPECT_EQ(s1.rejected, 0u);
    EXPECT_EQ(list.count, 0u);

    const CmdlineSeedStats s2 = SeedAllowlistFromCmdline("quiet smoke=ring3 peexec=GAME.EXE", list);
    EXPECT_EQ(s2.installed, 0u);
    EXPECT_EQ(s2.rejected, 0u);
    EXPECT_EQ(list.count, 0u);

    u8 probe[kImageDigestBytes] = {};
    EXPECT_TRUE(ParseExactHexDigest(kDigestLower, kImageDigestHexChars, probe));
    EXPECT_FALSE(GuardPreauthAllows(list, probe, true, false));
}

void TestCaseInsensitiveExactMatchAndCsv()
{
    GuardAllowlist list;
    char cmdline[512];
    std::snprintf(cmdline, sizeof(cmdline), "quiet guard-allow=%s,%s guard-allow=%s", kDigestLower, kDigestMixed,
                  kDigestUpper);

    u32 callback_count = 0;
    auto cb = [](const u8*, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    const CmdlineSeedStats stats = SeedAllowlistFromCmdline(cmdline, list, cb, &callback_count);

    // kDigestUpper duplicates kDigestLower, so only 2 distinct digests install.
    EXPECT_EQ(stats.installed, 2u);
    EXPECT_EQ(stats.duplicates, 1u);
    EXPECT_EQ(stats.rejected, 0u);
    EXPECT_EQ(stats.dropped_full, 0u);
    EXPECT_EQ(callback_count, 2u);
    EXPECT_EQ(list.count, 2u);

    u8 d_upper[kImageDigestBytes] = {};
    u8 d_mixed[kImageDigestBytes] = {};
    u8 d_other[kImageDigestBytes] = {};
    EXPECT_TRUE(ParseExactHexDigest(kDigestUpper, kImageDigestHexChars, d_upper));
    EXPECT_TRUE(ParseExactHexDigest(kDigestMixed, kImageDigestHexChars, d_mixed));
    EXPECT_TRUE(ParseExactHexDigest(kDigestOther, kImageDigestHexChars, d_other));

    // Exact digest matches (case-insensitive hex).
    EXPECT_TRUE(GuardPreauthAllows(list, d_upper, true, false));
    EXPECT_TRUE(GuardPreauthAllows(list, d_mixed, true, false));
    // Non-matching digest stays default-denied.
    EXPECT_FALSE(GuardPreauthAllows(list, d_other, true, false));
    // Byte-less descriptor (e.g. thread) can never be pre-authorised.
    EXPECT_FALSE(GuardPreauthAllows(list, d_upper, false, false));
    EXPECT_FALSE(GuardPreauthAllows(list, nullptr, true, false));
    // Explicit malware hash-denylist entry is never bypassed by guard-allow=.
    EXPECT_FALSE(GuardPreauthAllows(list, d_upper, true, true));
}

void TestRejectsMalformedPathsWildcardsAndCollisions()
{
    // Exact-length parser rejects 63-char, 65-char, and 64-char+non-hex suffix.
    u8 tmp[kImageDigestBytes] = {};
    EXPECT_FALSE(ParseExactHexDigest(kDigestLower, 63, tmp));
    char with_suffix[128];
    std::snprintf(with_suffix, sizeof(with_suffix), "%sxyz", kDigestLower);
    EXPECT_FALSE(ParseExactHexDigest(with_suffix, 67, tmp));
    std::snprintf(with_suffix, sizeof(with_suffix), "%sa", kDigestLower);
    EXPECT_FALSE(ParseExactHexDigest(with_suffix, 65, tmp));

    // Path-like names, traversal, wildcards, empty fields, and suffix garbage
    // must all be rejected; only the one valid digest in the middle installs.
    GuardAllowlist list;
    char cmdline[1024];
    std::snprintf(cmdline, sizeof(cmdline),
                  "xguard-allow=%s guard-allow-extra=%s "
                  "guard-allow= "
                  "guard-allow=UnityPlayer.dll,*,../evil.dll,/UNITYPLA.DLL,C:\\game.exe "
                  "guard-allow=,%s,,%sxyz,%s",
                  kDigestOther, kDigestOther, kDigestLower, kDigestMixed, kDigestMixed);

    const CmdlineSeedStats stats = SeedAllowlistFromCmdline(cmdline, list);
    EXPECT_EQ(stats.installed, 2u);
    // Rejections: empty `guard-allow=` (1) + 5 path/wildcard fields (5)
    //             + 2 empty CSV fields around kDigestLower (2)
    //             + 1 trailing-garbage field (1) = 9
    EXPECT_EQ(stats.rejected, 9u);
    EXPECT_EQ(list.count, 2u);

    u8 d_other[kImageDigestBytes] = {};
    EXPECT_TRUE(ParseExactHexDigest(kDigestOther, kImageDigestHexChars, d_other));
    EXPECT_FALSE(GuardPreauthAllows(list, d_other, true, false));
}

void TestBoundedCapacityCap()
{
    GuardAllowlist list;
    u8 digest[kImageDigestBytes] = {};
    char hex[kImageDigestHexChars + 1] = {};

    for (u32 i = 0; i < kMaxGuardAllowedDigests; ++i)
    {
        MakeDigestByte(i, digest, hex);
        char tok[128];
        std::snprintf(tok, sizeof(tok), "guard-allow=%s", hex);
        const CmdlineSeedStats s = SeedAllowlistFromCmdline(tok, list);
        EXPECT_EQ(s.installed, 1u);
        EXPECT_EQ(s.dropped_full, 0u);
    }
    EXPECT_EQ(list.count, kMaxGuardAllowedDigests);

    // 257th distinct digest must be dropped and NOT reported as installed.
    MakeDigestByte(kMaxGuardAllowedDigests, digest, hex);
    char overflow_cmd[128];
    std::snprintf(overflow_cmd, sizeof(overflow_cmd), "guard-allow=%s", hex);
    u32 cb_calls = 0;
    auto cb = [](const u8*, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    const CmdlineSeedStats overflow_stats = SeedAllowlistFromCmdline(overflow_cmd, list, cb, &cb_calls);
    EXPECT_EQ(overflow_stats.installed, 0u);
    EXPECT_EQ(overflow_stats.dropped_full, 1u);
    EXPECT_EQ(cb_calls, 0u);
    EXPECT_EQ(list.count, kMaxGuardAllowedDigests);
    EXPECT_FALSE(GuardPreauthAllows(list, digest, true, false));

    // Removing one entry makes room for exactly one more.
    EXPECT_TRUE(list.RemoveAt(0));
    EXPECT_EQ(list.count, kMaxGuardAllowedDigests - 1u);
    const CmdlineSeedStats retry_stats = SeedAllowlistFromCmdline(overflow_cmd, list, cb, &cb_calls);
    EXPECT_EQ(retry_stats.installed, 1u);
    EXPECT_EQ(cb_calls, 1u);
    EXPECT_TRUE(GuardPreauthAllows(list, digest, true, false));
}

} // namespace

int main()
{
    TestUnsetAndDefaultDeny();
    TestCaseInsensitiveExactMatchAndCsv();
    TestRejectsMalformedPathsWildcardsAndCollisions();
    TestBoundedCapacityCap();
    return finish_main("image_guard_preauth");
}
