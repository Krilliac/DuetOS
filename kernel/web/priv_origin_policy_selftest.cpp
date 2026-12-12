#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "web/priv_origin_policy.h"
#include "web/priv_origin_policy_test_vectors.h"
#include "web/priv_origin_policy_trust.h"

/*
 * Boot self-test for the signed privileged-origin policy (DP-22). Runs the
 * REAL parse + firmware-trust-root verify over the dev-signed fixture, then
 * mutates a stack copy to prove each fail-closed leg. Two RSA-2048 verifies
 * (accept + tamper); everything else is rejected before the RSA step. In a
 * build whose privileged-origin root is not the dev key (release), the
 * checks are that the dev-signed fixture is REFUSED (its key is not trusted
 * at all outside Debug -> BadSignature) and that no image policy => none.
 * Chained from PrivBindingSelfTest. Silent on FAIL except the FAIL line +
 * kBootSelftestFail probe; one PASS line on success.
 */

namespace duetos::web::priv
{
namespace
{
namespace tv = duetos::web::priv::testvec;
namespace ab = duetos::apps::browser::priv;

// Scratch for the mutated copies (boot thread only; the self-test runs once).
duetos::u8 g_scratch[tv::kPolicyFixtureValidBytes];
PrivOriginPolicy g_policy;

void CopyFixture()
{
    for (duetos::u32 i = 0; i < tv::kPolicyFixtureValidBytes; ++i)
        g_scratch[i] = tv::kPolicyFixtureValid[i];
}

ab::SpkiPin Pin(const duetos::u8 (&bytes)[32])
{
    ab::SpkiPin p{};
    for (duetos::u32 i = 0; i < 32u; ++i)
        p.sha256[i] = bytes[i];
    return p;
}
} // namespace

void PrivOriginPolicySelfTest()
{
    auto fail = [](duetos::u32 c)
    {
        arch::SerialWrite("[priv-policy-selftest] FAIL check=");
        arch::SerialWriteHex(c);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, c);
    };

    if (!kPrivOriginDevRootFlavour)
    {
        // Release: the committed dev key is neither a firmware root nor the
        // policy root, so its signature does not verify (BadSignature), and
        // an image without a policy has none.
        if (PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, kPolicyMinVersion,
                                  &g_policy) != PolicyStatus::BadSignature ||
            g_policy.valid || PrivOriginPolicyFromImage(nullptr, 0u, &g_policy) != PolicyStatus::Missing)
        {
            fail(0x10);
            return;
        }
        g_policy = PrivOriginPolicy{};
        arch::SerialWrite("[priv-policy-selftest] PASS (release: dev-signed policy refused, no image policy => "
                          "none)\n");
        return;
    }

    // 1: the dev-signed fixture verifies against the firmware trust root.
    if (PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, kPolicyMinVersion, &g_policy) !=
            PolicyStatus::Ok ||
        !g_policy.valid || g_policy.count != 2u || g_policy.version != tv::kPolicyFixtureVersion)
    {
        fail(1);
        return;
    }

    // 2: per-origin bindings + pins + look-alike rejection on the parsed table.
    const ab::SpkiPin pin0 = Pin(tv::kPolicyFixturePin0);
    const ab::SpkiPin pin2 = Pin(tv::kPolicyFixturePin2);
    duetos::u16 caps = 0;
    const ab::OriginCheck claude{"https", "claude.ai", "/code/s", false, &pin0, 443u};
    const ab::OriginCheck tools{"https", "tools.duetos.test", "/console", false, &pin2, 8443u};
    const ab::OriginCheck crossPin{"https", "claude.ai", "/code", false, &pin2, 443u};
    const ab::OriginCheck sub{"https", "evil.claude.ai", "/code", false, &pin0, 443u};
    if (PrivOriginPolicyMatch(g_policy, claude, false, &caps) != 0 || caps != kPolicyCapMask ||
        PrivOriginPolicyMatch(g_policy, tools, false, &caps) != 1 || caps != kPolicyCapFsRead ||
        PrivOriginPolicyMatch(g_policy, crossPin, false, nullptr) != -1 ||
        PrivOriginPolicyMatch(g_policy, sub, true, nullptr) != -1)
    {
        fail(2);
        return;
    }

    // 3: one flipped payload byte (digest re-fixed would still break the RSA
    // signature; here the digest itself catches it first).
    CopyFixture();
    g_scratch[kPolicyHeaderBytes + 160u + 5u] ^= 0x01u;
    if (PrivOriginPolicyParse(g_scratch, tv::kPolicyFixtureValidBytes, kPolicyMinVersion, &g_policy) ==
            PolicyStatus::Ok ||
        g_policy.valid)
    {
        fail(3);
        return;
    }

    // 4: one flipped signature byte -> BadSignature.
    CopyFixture();
    g_scratch[tv::kPolicyFixtureValidBytes - 7u] ^= 0x80u;
    if (PrivOriginPolicyParse(g_scratch, tv::kPolicyFixtureValidBytes, kPolicyMinVersion, &g_policy) !=
        PolicyStatus::BadSignature)
    {
        fail(4);
        return;
    }

    // 5: truncation, unsigned envelope, rollback floor, wrong type tag.
    if (PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes - 1u, kPolicyMinVersion,
                              &g_policy) == PolicyStatus::Ok ||
        PrivOriginPolicyParse(tv::kPolicyFixtureUnsigned, tv::kPolicyFixtureUnsignedBytes, kPolicyMinVersion,
                              &g_policy) != PolicyStatus::Unsigned ||
        PrivOriginPolicyParse(tv::kPolicyFixtureValid, tv::kPolicyFixtureValidBytes, tv::kPolicyFixtureVersion + 1u,
                              &g_policy) != PolicyStatus::Rollback ||
        PrivOriginPolicyParse(tv::kPolicyFixtureWrongType, tv::kPolicyFixtureWrongTypeBytes, kPolicyMinVersion,
                              &g_policy) != PolicyStatus::WrongType)
    {
        fail(5);
        return;
    }

    // 6: an image without a policy has none (fail closed), and two entries
    // with overlapping prefixes on one host+port are refused after the
    // signature verifies.
    if (PrivOriginPolicyFromImage(nullptr, 0u, &g_policy) != PolicyStatus::Missing || g_policy.valid ||
        PrivOriginPolicyParse(tv::kPolicyFixtureOverlap, tv::kPolicyFixtureOverlapBytes, kPolicyMinVersion,
                              &g_policy) != PolicyStatus::BadEntry)
    {
        fail(6);
        return;
    }

    g_policy = PrivOriginPolicy{};
    arch::SerialWrite("[priv-policy-selftest] PASS (dev-signed policy verified via firmware trust root, per-origin "
                      "bindings+pins, tamper/sig-flip/truncate/unsigned/rollback/wrong-type/overlap rejected)\n");
}

} // namespace duetos::web::priv
