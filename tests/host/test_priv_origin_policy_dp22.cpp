// DP-22: signed privileged-origin policy (kernel/web/priv_origin_policy.*).
//
// Links the REAL policy parser, the REAL firmware-package envelope + FWSG
// RSA verifier (kernel/loader/firmware_package.cpp) and the real crypto, and
// drives them with the dev-signed fixtures produced by
// tools/build/priv-origin-sign.py --emit-test-fixture:
//   - valid policy accepted; labels, versions, caps, pins as signed
//   - every single-byte flip anywhere in the file rejected
//   - wrong signing key, unsigned envelope, wrong type tag rejected
//   - every truncation and any trailing byte / oversize input rejected
//   - rollback below the floor rejected
//   - an origin not in the list (or with a foreign pin) is denied
//   - per-origin binding bits map 1:1 onto the armed CapSet
//   (dp22b, built with DUETOS_BUILD_FLAVOR=1 = Debug)
//   - the build's single privileged-origin root is the dev key; a policy
//     signed by any other key (the throwaway production fixture) is refused
//   - overlapping prefixes on one host+port are refused after the signature
//   - the confirm-dialog description names scheme://host:port + bindings
//   - an image without a policy has none

#include "host_test_helper.h"

#include "security/privilege/scope.h"
#include "web/priv_origin_policy.h"
#include "web/priv_origin_policy_test_vectors.h"
#include "web/priv_origin_policy_trust.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;
namespace wp = duetos::web::priv;
namespace tv = duetos::web::priv::testvec;
namespace ab = duetos::apps::browser::priv;
namespace sp = duetos::security::privilege;

ab::SpkiPin Pin(const u8 (&bytes)[32])
{
    ab::SpkiPin p{};
    std::memcpy(p.sha256, bytes, 32);
    return p;
}

wp::PolicyStatus Parse(const std::vector<u8>& blob, u32 minVersion, wp::PrivOriginPolicy* out)
{
    return wp::PrivOriginPolicyParse(blob.data(), static_cast<u32>(blob.size()), minVersion, out);
}

std::vector<u8> Valid()
{
    return std::vector<u8>(tv::kPolicyFixtureValid, tv::kPolicyFixtureValid + tv::kPolicyFixtureValidBytes);
}

void TestValidPolicyAccepted()
{
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(Parse(Valid(), wp::kPolicyMinVersion, &p)), static_cast<u32>(wp::PolicyStatus::Ok));
    EXPECT_TRUE(p.valid);
    EXPECT_EQ(p.version, tv::kPolicyFixtureVersion);
    EXPECT_EQ(p.count, 2u);
    EXPECT_STREQ(p.origins[0].host, "claude.ai");
    EXPECT_STREQ(p.origins[0].prefix, "/code");
    EXPECT_EQ(p.origins[0].port, 443u);
    EXPECT_EQ(p.origins[0].bindings, wp::kPolicyCapMask);
    EXPECT_EQ(p.origins[0].pins.count, 2u);
    EXPECT_STREQ(p.origins[0].label, "https://claude.ai/code");
    EXPECT_STREQ(p.origins[1].host, "tools.duetos.test");
    EXPECT_EQ(p.origins[1].port, 8443u);
    EXPECT_EQ(p.origins[1].bindings, wp::kPolicyCapFsRead);
    EXPECT_STREQ(p.origins[1].label, "https://tools.duetos.test:8443/console");
    EXPECT_EQ(std::memcmp(p.origins[1].pins.pins[0].sha256, tv::kPolicyFixturePin2, 32), 0);
}

void TestEveryByteFlipRejected()
{
    // Exhaustive: no byte of a signed policy is malleable. This includes the
    // FWSG trailer's reserved field, which the firmware verifier itself does
    // not authenticate (the policy parser pins it to zero).
    u32 accepted = 0;
    u32 firstAccepted = 0xFFFFFFFFu;
    for (u32 i = 0; i < tv::kPolicyFixtureValidBytes; ++i)
    {
        std::vector<u8> b = Valid();
        b[i] ^= 0x01u;
        wp::PrivOriginPolicy p{};
        if (Parse(b, wp::kPolicyMinVersion, &p) == wp::PolicyStatus::Ok || p.valid)
        {
            ++accepted;
            if (firstAccepted == 0xFFFFFFFFu)
                firstAccepted = i;
        }
    }
    if (accepted != 0u)
        std::printf("  byte-flip accepted at offset %u (%u total)\n", firstAccepted, accepted);
    EXPECT_EQ(accepted, 0u);
}

void TestWrongKeyUnsignedWrongTypeBadEntry()
{
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureWrongKey, tv::kPolicyFixtureWrongKeyBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadSignature));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureUnsigned, tv::kPolicyFixtureUnsignedBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::Unsigned));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureWrongType, tv::kPolicyFixtureWrongTypeBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::WrongType));
    EXPECT_FALSE(p.valid);
    // Signature verifies, but the table is malformed (uppercase host).
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureBadEntry, tv::kPolicyFixtureBadEntryBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadEntry));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(p.count, 0u);
}

void TestTruncatedAndOversizedRejected()
{
    const std::vector<u8> v = Valid();
    u32 accepted = 0;
    for (u32 n = 0; n < v.size(); ++n)
    {
        wp::PrivOriginPolicy p{};
        if (wp::PrivOriginPolicyParse(v.data(), n, wp::kPolicyMinVersion, &p) == wp::PolicyStatus::Ok || p.valid)
            ++accepted;
    }
    EXPECT_EQ(accepted, 0u);

    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(nullptr, 0u, wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadSize));

    // One trailing byte after the signature trailer: unauthenticated -> refused.
    std::vector<u8> tail = v;
    tail.push_back(0u);
    EXPECT_EQ(static_cast<u32>(Parse(tail, wp::kPolicyMinVersion, &p)), static_cast<u32>(wp::PolicyStatus::BadLayout));
    EXPECT_FALSE(p.valid);

    // Larger than the hard ceiling: refused before any parsing.
    std::vector<u8> huge = v;
    huge.resize(wp::kPolicyFileMaxBytes + 1u, 0u);
    EXPECT_EQ(static_cast<u32>(Parse(huge, wp::kPolicyMinVersion, &p)), static_cast<u32>(wp::PolicyStatus::BadSize));
}

void TestRollbackFloor()
{
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(Parse(Valid(), tv::kPolicyFixtureVersion, &p)), static_cast<u32>(wp::PolicyStatus::Ok));
    EXPECT_EQ(static_cast<u32>(Parse(Valid(), tv::kPolicyFixtureVersion + 1u, &p)),
              static_cast<u32>(wp::PolicyStatus::Rollback));
    EXPECT_FALSE(p.valid);
}

void TestOriginMatchingAndCaps()
{
    wp::PrivOriginPolicy p{};
    if (Parse(Valid(), wp::kPolicyMinVersion, &p) != wp::PolicyStatus::Ok)
    {
        EXPECT_TRUE(false);
        return;
    }
    const ab::SpkiPin pin0 = Pin(tv::kPolicyFixturePin0);
    const ab::SpkiPin pin1 = Pin(tv::kPolicyFixturePin1);
    const ab::SpkiPin pin2 = Pin(tv::kPolicyFixturePin2);
    ab::SpkiPin foreign{};
    for (u32 i = 0; i < 32u; ++i)
        foreign.sha256[i] = static_cast<u8>(0x40u + i);

    u16 caps = 0;
    EXPECT_EQ(wp::PrivOriginPolicyMatch(p, ab::OriginCheck{"https", "claude.ai", "/code/s", false, &pin1, 443u}, false,
                                        &caps),
              0);
    EXPECT_EQ(caps, wp::kPolicyCapMask);
    EXPECT_EQ(wp::PrivOriginPolicyMatch(
                  p, ab::OriginCheck{"https", "tools.duetos.test", "/console", false, &pin2, 8443u}, false, &caps),
              1);
    EXPECT_EQ(caps, wp::kPolicyCapFsRead);

    // Not in the list: other host, subdomain, other path, other port, http.
    const ab::OriginCheck denied[] = {
        {"https", "example.com", "/code", false, &pin0, 443u},
        {"https", "evil.claude.ai", "/code", false, &pin0, 443u},
        {"https", "claude.ai", "/settings", false, &pin0, 443u},
        {"https", "claude.ai", "/code", false, &pin0, 8443u},
        {"http", "claude.ai", "/code", false, &pin0, 443u},
        {"https", "tools.duetos.test", "/console", false, &pin2, 443u},
    };
    for (const ab::OriginCheck& c : denied)
    {
        EXPECT_EQ(wp::PrivOriginPolicyMatch(p, c, false, nullptr), -1);
        EXPECT_EQ(wp::PrivOriginPolicyMatch(p, c, true, nullptr), -1);
    }
    // Listed origin, but a pin that belongs to the OTHER origin / a foreign
    // pin / a redirect: lexically on the origin, never privileged.
    const ab::OriginCheck wrongPin{"https", "claude.ai", "/code", false, &pin2, 443u};
    const ab::OriginCheck foreignPin{"https", "claude.ai", "/code", false, &foreign, 443u};
    const ab::OriginCheck redirected{"https", "claude.ai", "/code", true, &pin0, 443u};
    EXPECT_EQ(wp::PrivOriginPolicyMatch(p, wrongPin, false, nullptr), -1);
    EXPECT_EQ(wp::PrivOriginPolicyMatch(p, foreignPin, false, nullptr), -1);
    EXPECT_EQ(wp::PrivOriginPolicyMatch(p, redirected, false, nullptr), -1);
    EXPECT_EQ(wp::PrivOriginPolicyMatch(p, wrongPin, true, nullptr), 0);

    // An invalid / empty policy denies everything (no compiled-in fallback).
    const wp::PrivOriginPolicy empty{};
    EXPECT_EQ(wp::PrivOriginPolicyMatch(empty, ab::OriginCheck{"https", "claude.ai", "/code", false, &pin0, 443u},
                                        false, nullptr),
              -1);

    // Per-origin caps intersect the armed scope bit-for-bit (browser PrivArm).
    EXPECT_EQ(wp::kPolicyCapFsRead, static_cast<u16>(1u << static_cast<u32>(sp::Cap::FsRead)));
    EXPECT_EQ(wp::kPolicyCapFsWrite, static_cast<u16>(1u << static_cast<u32>(sp::Cap::FsWrite)));
    EXPECT_EQ(wp::kPolicyCapProcSpawn, static_cast<u16>(1u << static_cast<u32>(sp::Cap::ProcSpawn)));
    EXPECT_EQ(wp::kPolicyCapKernelRead, static_cast<u16>(1u << static_cast<u32>(sp::Cap::KernelRead)));
    EXPECT_EQ(wp::kPolicyCapNet, static_cast<u16>(1u << static_cast<u32>(sp::Cap::Net)));
    sp::CapSet toolsScope = sp::DefaultArmScope();
    toolsScope.bits = static_cast<u16>(toolsScope.bits & p.origins[1].bindings);
    EXPECT_TRUE(toolsScope.Has(sp::Cap::FsRead));
    EXPECT_FALSE(toolsScope.Has(sp::Cap::FsWrite));
    EXPECT_FALSE(toolsScope.Has(sp::Cap::ProcSpawn));
    EXPECT_FALSE(toolsScope.Has(sp::Cap::KernelRead));
    EXPECT_FALSE(toolsScope.Has(sp::Cap::Net));
}
void TestDebugRootIsDevKey()
{
    EXPECT_TRUE(wp::kPrivOriginDevRootFlavour);
    EXPECT_TRUE(wp::kPrivOriginTrustRoot != nullptr);
    if (wp::kPrivOriginTrustRoot != nullptr)
        EXPECT_EQ(static_cast<u32>(wp::kPrivOriginTrustRoot->pubkey_id),
                  static_cast<u32>(duetos::core::kFwPubkeyIdDev));
    // No production header in this build: the firmware set is the dev root
    // only, so the throwaway-production-signed fixture is an unknown key.
    EXPECT_FALSE(duetos::core::kFwHasProductionTrustRoot);
    EXPECT_TRUE(duetos::core::kFwDevRootTrusted);
    EXPECT_EQ(duetos::core::kFwTrustRootCount, 1u);
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureProd, tv::kPolicyFixtureProdBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadSignature));
    EXPECT_FALSE(p.valid);
}

void TestOverlappingPrefixesRejected()
{
    // Signed by the trusted dev key, but "/code" and "/code/admin" on
    // claude.ai:443 overlap: a URL under /code/admin would match both.
    wp::PrivOriginPolicy p{};
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyParse(tv::kPolicyFixtureOverlap, tv::kPolicyFixtureOverlapBytes,
                                                         wp::kPolicyMinVersion, &p)),
              static_cast<u32>(wp::PolicyStatus::BadEntry));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(p.count, 0u);
}

void TestDescribeNamesExactOrigin()
{
    wp::PrivOriginPolicy p{};
    if (Parse(Valid(), wp::kPolicyMinVersion, &p) != wp::PolicyStatus::Ok)
    {
        EXPECT_TRUE(false);
        return;
    }
    char origin[128];
    char words[128];
    // Port spelled out even when it is the https default (the label omits it).
    EXPECT_TRUE(wp::PrivOriginPolicyDescribe(p.origins[0], p.origins[0].bindings, origin, sizeof(origin), words,
                                             sizeof(words)));
    EXPECT_STREQ(origin, "https://claude.ai:443/code");
    EXPECT_STREQ(words, "read files, write files, start programs, read kernel state, make network requests");
    EXPECT_TRUE(wp::PrivOriginPolicyDescribe(p.origins[1], p.origins[1].bindings, origin, sizeof(origin), words,
                                             sizeof(words)));
    EXPECT_STREQ(origin, "https://tools.duetos.test:8443/console");
    EXPECT_STREQ(words, "read files");
    EXPECT_TRUE(wp::PrivOriginPolicyDescribe(p.origins[1], 0u, origin, sizeof(origin), words, sizeof(words)));
    EXPECT_STREQ(words, "nothing");
    // Too-small buffers: truncated, NUL-terminated, reported.
    char tiny[8];
    EXPECT_FALSE(
        wp::PrivOriginPolicyDescribe(p.origins[0], p.origins[0].bindings, tiny, sizeof(tiny), words, sizeof(words)));
    EXPECT_EQ(std::strlen(tiny), sizeof(tiny) - 1u);
}

void TestImageWithoutPolicyHasNone()
{
    wp::PrivOriginPolicy p{};
    p.valid = true;
    EXPECT_EQ(static_cast<u32>(wp::PrivOriginPolicyFromImage(nullptr, 0u, &p)),
              static_cast<u32>(wp::PolicyStatus::Missing));
    EXPECT_FALSE(p.valid);
    EXPECT_EQ(
        static_cast<u32>(wp::PrivOriginPolicyFromImage(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, &p)),
        static_cast<u32>(wp::PolicyStatus::Ok));
}
} // namespace

int main()
{
    TestValidPolicyAccepted();
    TestEveryByteFlipRejected();
    TestWrongKeyUnsignedWrongTypeBadEntry();
    TestTruncatedAndOversizedRejected();
    TestRollbackFloor();
    TestOriginMatchingAndCaps();
    TestDebugRootIsDevKey();
    TestOverlappingPrefixesRejected();
    TestDescribeNamesExactOrigin();
    TestImageWithoutPolicyHasNone();
    return ::duetos_host_test::finish_main("priv_origin_policy_dp22");
}
