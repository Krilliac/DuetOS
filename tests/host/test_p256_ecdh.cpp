// Covers: kernel/crypto/p256.{h,cpp} (constant-time NIST P-256 ECDH). Vectors: RFC 5903 section 8.1 (256-bit random
// ECP group), the textbook 1*G / 2*G / (n-1)*G points, and the peer-point / scalar rejection rules of RFC 8446 7.4.2
// and SEC1 3.2.2.1.

#include "crypto/p256.h"
#include "host_test_helper.h"

#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos::crypto;

int Hex1(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    return (c | 0x20) - 'a' + 10;
}

void FromHex(const char* s, u8* out, std::size_t n)
{
    for (std::size_t i = 0; i < n; ++i)
        out[i] = static_cast<u8>((Hex1(s[2 * i]) << 4) | Hex1(s[2 * i + 1]));
}

struct Pub
{
    u8 b[65];
};

Pub MakePub(const char* x_hex, const char* y_hex)
{
    Pub p{};
    p.b[0] = 0x04;
    FromHex(x_hex, p.b + 1, 32);
    FromHex(y_hex, p.b + 33, 32);
    return p;
}

constexpr const char* kI = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
constexpr const char* kGix = "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180";
constexpr const char* kGiy = "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3";
constexpr const char* kR = "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53";
constexpr const char* kGrx = "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63";
constexpr const char* kGry = "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB";
constexpr const char* kZ = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";
constexpr const char* kGx = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
constexpr const char* kGy = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";
constexpr const char* kG2x = "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978";
constexpr const char* kG2y = "07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1";
constexpr const char* kP = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";
constexpr const char* kN = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
constexpr const char* kNm1 = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550";
// p - Gy: the y of (n-1)*G = -G.
constexpr const char* kNegGy = "B01CBD1C01E58065711814B583F061E9D431CCA994CEA1313449BF97C840AE0A";

bool PubEq(const u8* a, const Pub& b)
{
    return std::memcmp(a, b.b, 65) == 0;
}

void TestRfc5903()
{
    u8 i[32], r[32];
    FromHex(kI, i, 32);
    FromHex(kR, r, 32);
    u8 gi[65], gr[65];
    EXPECT_TRUE(P256PublicKey(i, gi));
    EXPECT_TRUE(P256PublicKey(r, gr));
    EXPECT_TRUE(PubEq(gi, MakePub(kGix, kGiy)));
    EXPECT_TRUE(PubEq(gr, MakePub(kGrx, kGry)));
    u8 want[32];
    FromHex(kZ, want, 32);
    u8 z1[32] = {}, z2[32] = {};
    EXPECT_TRUE(P256Ecdh(i, gr, z1));
    EXPECT_TRUE(P256Ecdh(r, gi, z2));
    EXPECT_TRUE(std::memcmp(z1, want, 32) == 0);
    EXPECT_TRUE(std::memcmp(z2, want, 32) == 0);
}

void TestKnownMultiples()
{
    u8 k[32] = {};
    u8 pub[65];
    k[31] = 1;
    EXPECT_TRUE(P256PublicKey(k, pub));
    EXPECT_TRUE(PubEq(pub, MakePub(kGx, kGy)));
    k[31] = 2;
    EXPECT_TRUE(P256PublicKey(k, pub));
    EXPECT_TRUE(PubEq(pub, MakePub(kG2x, kG2y)));
    FromHex(kNm1, k, 32);
    EXPECT_TRUE(P256PublicKey(k, pub));
    EXPECT_TRUE(PubEq(pub, MakePub(kGx, kNegGy)));
}

void TestScalarRange()
{
    u8 zero[32] = {};
    u8 n[32], nm1[32], big[32];
    FromHex(kN, n, 32);
    FromHex(kNm1, nm1, 32);
    std::memset(big, 0xFF, sizeof(big));
    u8 pub[65];
    std::memset(pub, 0xAA, sizeof(pub));
    EXPECT_FALSE(P256PrivateIsValid(zero));
    EXPECT_FALSE(P256PrivateIsValid(n));
    EXPECT_FALSE(P256PrivateIsValid(big));
    EXPECT_TRUE(P256PrivateIsValid(nm1));
    EXPECT_FALSE(P256PublicKey(zero, pub));
    EXPECT_FALSE(P256PublicKey(n, pub));
    EXPECT_TRUE(pub[1] == 0xAA); // untouched on failure
    u8 g[65];
    const Pub gp = MakePub(kGx, kGy);
    std::memcpy(g, gp.b, 65);
    u8 z[32];
    std::memset(z, 0x55, sizeof(z));
    EXPECT_FALSE(P256Ecdh(zero, g, z));
    EXPECT_FALSE(P256Ecdh(n, g, z));
    EXPECT_TRUE(z[0] == 0x55);
}

void TestPeerValidation()
{
    u8 d[32];
    FromHex(kI, d, 32);
    u8 z[32];
    Pub ok = MakePub(kGrx, kGry);
    EXPECT_TRUE(P256PointIsValid(ok.b));
    EXPECT_TRUE(P256Ecdh(d, ok.b, z));

    Pub bad = ok;
    bad.b[64] ^= 1; // off the curve
    EXPECT_FALSE(P256PointIsValid(bad.b));
    EXPECT_FALSE(P256Ecdh(d, bad.b, z));

    bad = ok;
    bad.b[0] = 0x02; // compressed form is not accepted
    EXPECT_FALSE(P256PointIsValid(bad.b));
    bad.b[0] = 0x00; // infinity / zero prefix
    EXPECT_FALSE(P256PointIsValid(bad.b));
    bad.b[0] = 0x06; // hybrid
    EXPECT_FALSE(P256PointIsValid(bad.b));

    Pub zero{};
    zero.b[0] = 0x04; // (0,0) is not on the curve
    EXPECT_FALSE(P256PointIsValid(zero.b));

    // x == p (non-canonical): same residue as x = 0, which is not on the curve either, but the range check must be
    // what rejects coordinates >= p. Use Gx + p-style: x = p, y = anything.
    Pub nc = ok;
    FromHex(kP, nc.b + 1, 32);
    EXPECT_FALSE(P256PointIsValid(nc.b));
    nc = ok;
    FromHex(kP, nc.b + 33, 32);
    EXPECT_FALSE(P256PointIsValid(nc.b));
    nc = ok;
    std::memset(nc.b + 1, 0xFF, 32);
    EXPECT_FALSE(P256PointIsValid(nc.b));
}

void TestNegativeAndAgreement()
{
    // d*(-G) shares its x with d*G: ECDH only ever exposes x.
    u8 d[32];
    FromHex(kR, d, 32);
    Pub g = MakePub(kGx, kGy);
    Pub ng = MakePub(kGx, kNegGy);
    u8 a[32], b[32];
    EXPECT_TRUE(P256Ecdh(d, g.b, a));
    EXPECT_TRUE(P256Ecdh(d, ng.b, b));
    EXPECT_TRUE(std::memcmp(a, b, 32) == 0);
    // And equals the x of the public key.
    u8 pub[65];
    EXPECT_TRUE(P256PublicKey(d, pub));
    EXPECT_TRUE(std::memcmp(a, pub + 1, 32) == 0);
}

} // namespace

int main()
{
    TestRfc5903();
    TestKnownMultiples();
    TestScalarRange();
    TestPeerValidation();
    TestNegativeAndAgreement();
    return ::duetos_host_test::finish_main("p256_ecdh");
}
