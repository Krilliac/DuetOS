// cert-ecdsa-der-and-edge-vectors: ECDSA certificate signatures, through the
// same VerifyRawSigEc that checks a certificate, a CRL and an OCSP answer.
//
// Before the fix it read the DER loosely: bytes after the SEQUENCE, a third
// element inside it, padded INTEGERs and long-form lengths were all accepted,
// so one certificate had many encodings that verified.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/x509_verify.h"
#include "wycheproof_vectors.h"

#include <cstdio>
#include <iterator>
#include <string>
#include <vector>

namespace
{
using duetos::u32;
using duetos::u8;

std::vector<u8> Hex(const char* s)
{
    std::vector<u8> out;
    for (; s[0] != '\0'; s += 2)
        out.push_back(static_cast<u8>(std::stoi(std::string(s, 2), nullptr, 16)));
    return out;
}

bool Verify(const std::vector<u8>& pub, const std::vector<u8>& msg, const std::vector<u8>& sig)
{
    return duetos::net::x509::HostTestVerifyEcdsaSignature(pub.data(), static_cast<u32>(pub.size()), msg.data(),
                                                           static_cast<u32>(msg.size()), sig.data(),
                                                           static_cast<u32>(sig.size()));
}

template <size_t N>
void RunTable(const char* name, const wycheproof::Ecdsa (&table)[N])
{
    for (const auto& v : table)
    {
        const std::vector<u8> msg = Hex(v.msg);
        if (msg.empty())
            continue; // a certificate body is never empty; VerifyRawSigEc refuses it
        const bool got = Verify(Hex(v.pub), msg, Hex(v.sig));
        if (got != v.valid)
        {
            std::fprintf(stderr, "FAIL: %s tcId %d (%s): got %s\n", name, v.tc, v.comment, got ? "valid" : "invalid");
            ++duetos_host_test::failure_count();
        }
    }
}

// The forms named in the finding, made from one valid signature.
void TestTrailingAndPadding()
{
    const wycheproof::Ecdsa* good = nullptr;
    for (const auto& v : wycheproof::kEcdsaP256Sha256)
    {
        // r without a pad byte: 30 len 02 20 r ...
        if (v.valid && v.msg[0] != '\0' && std::string(v.sig).substr(4, 4) == "0220")
        {
            good = &v;
            break;
        }
    }
    EXPECT_TRUE(good != nullptr);
    if (good == nullptr)
        return;
    const std::vector<u8> pub = Hex(good->pub);
    const std::vector<u8> msg = Hex(good->msg);
    const std::vector<u8> sig = Hex(good->sig);
    const auto run = [&](const std::vector<u8>& s)
    { return Verify(pub, msg, s); };
    EXPECT_TRUE(run(sig));

    std::vector<u8> s = sig; // a byte after the SEQUENCE
    s.push_back(0x00);
    EXPECT_FALSE(run(s));

    s = sig; // a NULL inside the SEQUENCE, after s
    s.push_back(0x05);
    s.push_back(0x00);
    s[1] = static_cast<u8>(s[1] + 2u);
    EXPECT_FALSE(run(s));

    s = sig; // r with two zero bytes in front
    s.insert(s.begin() + 4, 2, 0x00);
    s[1] = static_cast<u8>(s[1] + 2u);
    s[3] = static_cast<u8>(s[3] + 2u);
    EXPECT_FALSE(run(s));

    s = sig; // r with one zero byte that its top bit does not call for
    if (sig[4] < 0x80)
    {
        s.insert(s.begin() + 4, 1, 0x00);
        s[1] = static_cast<u8>(s[1] + 1u);
        s[3] = static_cast<u8>(s[3] + 1u);
        EXPECT_FALSE(run(s));
    }
}
} // namespace

int main()
{
    // A shorter table would pass without a word.
    static_assert(std::size(wycheproof::kEcdsaP256Sha256) == 121);
    static_assert(std::size(wycheproof::kEcdsaP384Sha384) == 119);
    TestTrailingAndPadding();
    RunTable("P-256", wycheproof::kEcdsaP256Sha256);
    RunTable("P-384", wycheproof::kEcdsaP384Sha384);
    return duetos_host_test::finish_main("wycheproof_ecdsa");
}
