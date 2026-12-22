// tests/host/test_x509_verify.cpp
//
// Hosted unit test for the kernel X.509 certificate-chain verifier in
// `kernel/net/x509_verify.cpp` — the HTTPS trust path. Compiles the real
// production crypto stack (ASN.1 DER parse, RSA PKCS#1 v1.5 verify incl.
// RSA-4096, ECDSA P-256/P-384, SHA-256/384, X.509 cert parse, big-int
// modexp) and runs its built-in `X509VerifySelfTest()` natively.
//
// That self-test embeds real OpenSSL-signed DER fixtures and proves the
// leaf->root and leaf->intermediate->root paths verify TRUE while a
// tampered signature, wrong hostname, expired window, untrusted issuer,
// and a NON-CA certificate offered as an issuer all verify FALSE; it
// runs the extension-policy vectors (net/x509_ext_vectors.h) that pin
// the exact-DER, duplicate-extension and unknown-critical rejections;
// and it parses 8 real trust-store roots (6 RSA incl. one RSA-4096 +
// 2 ECDSA) and self-verifies one of each.
//
// This is the heaviest of the boot crypto self-tests (~the bulk of the
// ~200 s under-TCG crypto block). Hosted, it runs natively in a few
// seconds and gates every PR, so the in-kernel boot copy can stay gated
// behind the `selftests=full` opt-in (see kernel/core/boot_bringup.cpp).
//
// Kernel-only symbols (arch::SerialWrite, core::Panic*, debug::ProbeFire)
// come from crypto_host_shims.h, which captures SerialWrite into
// g_crypto_serial so we can read back the self-test's verdict line.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/x509_verify.h"
#include "x509_weak_rsa_vectors.h"

#include <string>

namespace
{
using duetos::u32;
using duetos::u8;

// rsa-minimum-modulus: a 512-bit key is factored in hours, so a certificate
// that carries one proves nothing, however good the signatures are.
void TestRsaMinimumModulus()
{
    using namespace weak_rsa;
    constexpr duetos::u64 kNow = 1798761600; // 2027-01-01
    const auto ok = [&](const u8* leaf, u32 leaf_len, bool with_inter)
    {
        const u8* chain[] = {kInter512Der};
        const u32 lens[] = {static_cast<u32>(sizeof(kInter512Der))};
        return duetos::net::x509::VerifyWithAnchor(leaf, leaf_len, with_inter ? chain : nullptr,
                                                   with_inter ? lens : nullptr, with_inter ? 1 : 0, "weak.duetos.test",
                                                   kNow, kRootDer, static_cast<u32>(sizeof(kRootDer)));
    };
    EXPECT_FALSE(ok(kLeaf512Der, sizeof(kLeaf512Der), true));
    EXPECT_FALSE(ok(kLeaf2048Via512Der, sizeof(kLeaf2048Via512Der), true)); // strong leaf, weak issuer
    EXPECT_FALSE(ok(kLeaf1024Der, sizeof(kLeaf1024Der), false));
    EXPECT_FALSE(ok(kLeaf2047Der, sizeof(kLeaf2047Der), false));
    EXPECT_TRUE(ok(kLeaf2048Der, sizeof(kLeaf2048Der), false));
}
} // namespace

int main()
{
    TestRsaMinimumModulus();
    g_crypto_serial.clear();
    duetos::net::x509::X509VerifySelfTest();

    // On success the verifier emits "[x509-verify-selftest] PASS (...)".
    // A failed positive/negative case logs a FAIL line (and the embedded
    // EcSelfTest it calls would log "[ec-selftest] FAIL"); a corrupt
    // fixture would trip a Panic shim (→ abort → test failure).
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[x509-verify-selftest] PASS") != std::string::npos);

    // The RFC 5280 §6.1.4(n) issuer gate (basicConstraints cA:TRUE +
    // keyUsage keyCertSign) is named in the PASS line. Assert it here so
    // a future edit that drops the gate cannot pass this test by simply
    // not running those cases — a shorter PASS line fails the build.
    EXPECT_TRUE(g_crypto_serial.find("basicConstraints+keyUsage issuer gate") != std::string::npos);

    // Same reasoning for the §4.2 / §6.1.4(k) extension-block policy: the
    // exact-DER, duplicate-extension and unknown-critical rejections are
    // what stop a malformed or ambiguous extension block from promoting a
    // certificate to an issuer. Deleting ExtensionPolicyChecks() would
    // shorten the PASS line, and this assert would catch it.
    EXPECT_TRUE(g_crypto_serial.find("exact-DER + duplicate-extension + unknown-critical rejection") !=
                std::string::npos);

    // And for the encoding-canonicalisation rules: a permissive length or
    // OID encoding lets one certificate be spelled several ways, which is
    // the same "two parsers disagree" hazard one level down. The single
    // terminal [3] rule is here for the same reason.
    EXPECT_TRUE(g_crypto_serial.find("canonical-OID + minimal-length + TBS-tail-schema + v3-only, "
                                     "SAN-suppresses-CN") != std::string::npos);

    // Wave 3 GAP closures: multi-intermediate chains (chain<=4), sha384WithRSA,
    // RSASSA-PSS-SHA256, and >16 SAN entries.
    EXPECT_TRUE(g_crypto_serial.find("sha384WithRSA + rsa-pss-sha256") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("chain<=4, SAN>16") != std::string::npos);
    return duetos_host_test::finish_main("x509_verify");
}
