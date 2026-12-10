// tests/host/test_bt_smp_crypto.cpp
//
// Known-answer tests for kernel/net/bluetooth/smp_crypto.{h,cpp}:
//   - AES-CMAC: RFC 4493 section 4 examples 1-4.
//   - f4 / f5 / f6 / g2: Bluetooth Core 5.4 Vol 3 Part H Appendix D.2-D.5.
//   - ah: Appendix D.7. c1 / s1: section 2.2.3 / 2.2.4 sample data.
//   - P-256: the SMP debug key pair (section 2.3.5.6.1) and the sample
//     ECDH pair whose DHKey is the f5 input W; invalid peer points rejected.
//   - P-256 constant-time ladder: 4 ECDH pairs + 8 edge scalars generated
//     with Python `cryptography`, invalid-curve (b+1) and non-canonical
//     peer points, private-key range edges.
// Every expected value was cross-checked against an independent
// implementation (Python `cryptography` CMAC/AES/ECDH) before landing.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/bluetooth/smp_crypto.h"

#include <cstring>

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

// Parse a hex string (spaces ignored) into `out`; returns byte count.
u32 Hex(const char* s, u8* out, u32 cap)
{
    u32 n = 0;
    int hi = -1;
    for (; *s != '\0'; ++s)
    {
        const char c = *s;
        int v = -1;
        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            v = c - 'A' + 10;
        if (v < 0)
            continue;
        if (hi < 0)
        {
            hi = v;
        }
        else
        {
            if (n < cap)
                out[n++] = static_cast<u8>((hi << 4) | v);
            hi = -1;
        }
    }
    return n;
}

bool Eq(const u8* a, const char* hex, u32 n)
{
    u8 b[64] = {};
    if (Hex(hex, b, sizeof(b)) != n)
        return false;
    return std::memcmp(a, b, n) == 0;
}

void TestCmac()
{
    u8 key[16], msg[64], out[16];
    Hex("2b7e1516 28aed2a6 abf71588 09cf4f3c", key, 16);
    Hex("6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51"
        "30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710",
        msg, 64);
    SmpAesCmac(key, nullptr, 0, out);
    EXPECT_TRUE(Eq(out, "bb1d6929 e9593728 7fa37d12 9b756746", 16));
    SmpAesCmac(key, msg, 16, out);
    EXPECT_TRUE(Eq(out, "070a16b4 6b4d4144 f79bdd9d d04a287c", 16));
    SmpAesCmac(key, msg, 40, out);
    EXPECT_TRUE(Eq(out, "dfa66747 de9ae630 30ca3261 1497c827", 16));
    SmpAesCmac(key, msg, 64, out);
    EXPECT_TRUE(Eq(out, "51f0bebf 7e3b9d92 fc497417 79363cfe", 16));
}

void TestScFunctions()
{
    u8 u[32], v[32], x[16], y[16], out[16];
    Hex("20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6", u, 32);
    Hex("55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd", v, 32);
    Hex("d5cb8454 d177733e ffffb2ec 712baeab", x, 16);
    Hex("a6e8e7cc 25a75f6e 216583f7 ff3dc4cf", y, 16);

    SmpF4(u, v, x, 0x00, out);
    EXPECT_TRUE(Eq(out, "f2c916f1 07a9bd1c f1eda1be a974872d", 16));

    u8 w[32], a1[7], a2[7], mackey[16], ltk[16];
    Hex("ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698", w, 32);
    Hex("00561237 37bfce", a1, 7);
    Hex("00a71370 2dcfc1", a2, 7);
    SmpF5(w, x, y, a1, a2, mackey, ltk);
    EXPECT_TRUE(Eq(mackey, "2965f176 a1084a02 fd3f6a20 ce636e20", 16));
    EXPECT_TRUE(Eq(ltk, "69867911 69d7cd23 980522b5 94750a38", 16));

    u8 r[16], iocap[3];
    Hex("12a3343b b453bb54 08da42d2 0c2d0fc8", r, 16);
    Hex("010102", iocap, 3);
    SmpF6(mackey, x, y, r, iocap, a1, a2, out);
    EXPECT_TRUE(Eq(out, "e3c47398 9cd0e8c5 d26c0b09 da958f61", 16));

    // g2: CMAC low 32 bits = 0x2f9ed5ba -> 0x2f9ed5ba mod 10^6 = 938554.
    EXPECT_EQ(SmpG2(u, v, x, y), 938554u);
}

void TestAhAndRpa()
{
    u8 irk[16], r[3], out[3];
    Hex("ec0234a3 57c8ad05 341010a6 0a397d9b", irk, 16);
    Hex("708194", r, 3);
    SmpAh(irk, r, out);
    EXPECT_TRUE(Eq(out, "0dfbaa", 3));
    const u8 rpa[6] = {0x70, 0x81, 0x94, 0x0d, 0xfb, 0xaa};
    EXPECT_TRUE(SmpResolveRpa(irk, rpa));
    u8 bad[6];
    std::memcpy(bad, rpa, 6);
    bad[5] ^= 0x01;
    EXPECT_FALSE(SmpResolveRpa(irk, bad));
    // Not an RPA (top bits 0b11 = static random).
    const u8 stat[6] = {0xF0, 0x81, 0x94, 0x0d, 0xfb, 0xaa};
    EXPECT_FALSE(SmpResolveRpa(irk, stat));
}

void TestLegacy()
{
    const u8 k[16] = {};
    u8 r[16], preq[7], pres[7], ia[6], ra[6], out[16];
    Hex("5783D521 56AD6F0E 6388274E C6702EE0", r, 16);
    // p1 = 05000800000302 || 07071000000101 || 00 || 01 (pres||preq||rat'||iat')
    Hex("05000800000302", pres, 7);
    Hex("07071000000101", preq, 7);
    Hex("A1A2A3A4A5A6", ia, 6);
    Hex("B1B2B3B4B5B6", ra, 6);
    SmpC1(k, r, preq, pres, 0x01, 0x00, ia, ra, out);
    EXPECT_TRUE(Eq(out, "1e1e3fef 878988ea d2a74dc5 bef13b86", 16));

    u8 r1[16], r2[16];
    Hex("000F0E0D 0C0B0A09 11223344 55667788", r1, 16);
    Hex("01020304 05060708 99AABBCC DDEEFF00", r2, 16);
    SmpS1(k, r1, r2, out);
    EXPECT_TRUE(Eq(out, "9a1fe1f0 e8b0f49b 5b4216ae 796da062", 16));
}

void TestP256()
{
    u8 da[32], db[32];
    Hex("3f49f6d4 a3c55f38 74c9b3e3 d2103f50 4aff607b eb40b799 5899b8a6 cd3c1abd", da, 32);
    Hex("55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd", db, 32);
    EXPECT_TRUE(P256PrivateKeyValid(da));

    P256PublicKey pa{}, pb{};
    EXPECT_TRUE(P256DerivePublicKey(da, &pa));
    EXPECT_TRUE(Eq(pa.x, "20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6", 32));
    EXPECT_TRUE(Eq(pa.y, "dc809c49 652aeb6d 63329abf 5a52155c 766345c2 8fed3024 741c8ed0 1589d28b", 32));
    EXPECT_TRUE(P256DerivePublicKey(db, &pb));
    EXPECT_TRUE(Eq(pb.x, "1ea1f0f0 1faf1d96 09592284 f19e4c00 47b58afd 8615a69f 559077b2 2faaa190", 32));
    EXPECT_TRUE(Eq(pb.y, "4c55f33e 429dad37 7356703a 9ab85160 472d1130 e28e3676 5f89aff9 15b1214a", 32));
    EXPECT_TRUE(P256PublicKeyValid(pa));

    u8 k1[32], k2[32];
    EXPECT_TRUE(P256Ecdh(da, pb, k1));
    EXPECT_TRUE(P256Ecdh(db, pa, k2));
    EXPECT_TRUE(Eq(k1, "ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698", 32));
    EXPECT_EQ(std::memcmp(k1, k2, 32), 0);

    // Invalid-curve defence: flip one bit of Y -> off curve -> rejected.
    P256PublicKey bad = pb;
    bad.y[31] ^= 0x01;
    EXPECT_FALSE(P256PublicKeyValid(bad));
    EXPECT_FALSE(P256Ecdh(da, bad, k1));
    // All-zero point is not on the curve.
    const P256PublicKey zero{};
    EXPECT_FALSE(P256Ecdh(da, zero, k1));
    // Coordinates >= p rejected.
    P256PublicKey big{};
    std::memset(big.x, 0xFF, 32);
    std::memset(big.y, 0xFF, 32);
    EXPECT_FALSE(P256PublicKeyValid(big));

    // Private key range: 0 and n rejected, n-1 accepted.
    u8 zero_k[32] = {};
    EXPECT_FALSE(P256PrivateKeyValid(zero_k));
    EXPECT_FALSE(P256DerivePublicKey(zero_k, &pa));
    u8 n[32];
    Hex("ffffffff 00000000 ffffffff ffffffff bce6faad a7179e84 f3b9cac2 fc632551", n, 32);
    EXPECT_FALSE(P256PrivateKeyValid(n));
    n[31] = 0x50;
    EXPECT_TRUE(P256PrivateKeyValid(n));
}

// Independent vectors: every expected value below was generated with
// Python `cryptography` 41 (OpenSSL 3.0 backend) -- derive_private_key /
// ECDH exchange -- not with this implementation.
struct EcdhVector
{
    const char* d;
    const char* qx;
    const char* qy;
    const char* peer_x;
    const char* peer_y;
    const char* shared_x;
};

constexpr EcdhVector kEcdhVectors[] = {
    {"be0e3912055be10e57487ce7a63af5de15e8b4ff2711a6c3571cda5218d716e9",
     "28800039f9fd51d53b58a2c5cdbf6045f9a23db3afda2f5034e13c4c36ca5d3a",
     "709556a5827cd6519cf7080226c8ae99aa2219081b9bc05fce699078cbd5479c",
     "d0f537d040cde7d112d9cf8ff9af7e10b12293654649a2ef3e1050fa543f5420",
     "125ac3a617c03557b77269e758d2a258d1b6e74918568c668f73a1c5b6f42acc",
     "1dfc7649c274bd05e181ba43a4196fdfc8f74eaa0e6ed8793092f49e0bf42f27"},
    {"0a5b6a74b01d9d63b9c27c2d1fadc6d9ca5398a757ac1c43d3d30299fbf827f7",
     "5f6375c645eee8831f43e8449de39f2cb969d73112c9e243252424a548b8c516",
     "b24a1610629779fec20768ae4ae2fb6113dbe19bcebaffcc961c39929eec59d8",
     "5aea9fcb79c7f1191c9e940171d92b61ce2fe3e01de9f55aa9cd8e5cc238edad",
     "4c09c753bd29cafe2dd6b900e70a9b851efcb540daa1f78704f0d35936a44ff8",
     "784d3588893f98f80454ad4335e7a96ffe670c4f096682b8ed1a3c6b11de78be"},
    {"2c2e9f9fd0b5d9edd1046cf7129dd55cf5d796e94fb03f26da33660d18c57959",
     "ef967464caf2373fd3a44b2f55e644afbf12f366dadf9054b2d01fe1e3d9c68b",
     "fc08771774433f0e00811fd1c6b9ebcf0a53029f7bb629b74bcf09710b2959d3",
     "e2cf7bb4b8131656410e11348e1d65f7bd96fa6994351d91609f6af1fe6f7349",
     "ba2d9681c2a5582c01d402776ba75495880b50afe0470abd1607c1309d143066",
     "de59ab42fe807c7574ac3a06f5a6042c30013bd33bd86994ba8875d075ce2567"},
    {"8bcc83f7b02d55117f2162b0ecd7904cf2f34ebd9500ffbdeb843031875ab45d",
     "cb16f325d5923e30cb1a39bc3b51f176d0e1a598675f4801d5fe2c1ec442b1d1",
     "6f6e2f5b7cec1e31e409cf273a31368239760add39662930d885cc27f43a24cf",
     "fd8b954695c041090f1230a1b7aae70f78c65c08f9653bd1c7a2edf478e1eaa6",
     "6ed71c6f0d4baee0de0f9e653966f2d22a5107ae3ac69fdc0452fe79bec14232",
     "5e5d2f6b8c489fd393a771c27da450ac7559723bd397b0c22d9201e5b94262f4"},
};

// Edge scalars: 1, 2, 3, 0xff, 2^255+1, n-1, n-2, 2^128-1 -> d*G.
struct PubVector
{
    const char* d;
    const char* x;
    const char* y;
};

constexpr PubVector kEdgeScalars[] = {
    {"0000000000000000000000000000000000000000000000000000000000000001",
     "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
     "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"},
    {"0000000000000000000000000000000000000000000000000000000000000002",
     "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
     "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"},
    {"0000000000000000000000000000000000000000000000000000000000000003",
     "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
     "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"},
    {"00000000000000000000000000000000000000000000000000000000000000ff",
     "f44b39759a2e6db723a6f90249972dfd08e95380f1fca470eacd1d03e5edf214",
     "befafccf223ca065f0a0db4eea93ff06a2116fca81f7a4a9436a8d917a02dede"},
    {"8000000000000000000000000000000000000000000000000000000000000001",
     "f808033c1c060c40db4b76f8c62dc8f16aa316952da3d54cfac436f9f815161a",
     "4cf4e7923c8fcc355ebbaeddaf2661d1a83cbf836a675a3fe979cc8646a8bf72"},
    {"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
     "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
     "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"},
    {"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
     "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
     "f888aaee24712fc0d6c26539608bcf244582521ac3167dd661fb4862dd878c2e"},
    {"00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
     "faa31e824f8143caeb2b0e68deee70bd45dc5b9a78fa0741ee22a6a7b9d0b22f",
     "e6078b5a598df8b65ba3d288e70db604a25d90279d586d11282d704f8bd18f2d"},
};

void TestP256Vectors()
{
    u32 checked = 0;
    for (const EcdhVector& v : kEcdhVectors)
    {
        u8 d[32], peer_x[32], peer_y[32];
        Hex(v.d, d, 32);
        Hex(v.peer_x, peer_x, 32);
        Hex(v.peer_y, peer_y, 32);
        P256PublicKey q{};
        EXPECT_TRUE(P256DerivePublicKey(d, &q));
        EXPECT_TRUE(Eq(q.x, v.qx, 32));
        EXPECT_TRUE(Eq(q.y, v.qy, 32));
        P256PublicKey peer{};
        std::memcpy(peer.x, peer_x, 32);
        std::memcpy(peer.y, peer_y, 32);
        u8 shared[32] = {};
        EXPECT_TRUE(P256Ecdh(d, peer, shared));
        EXPECT_TRUE(Eq(shared, v.shared_x, 32));
        ++checked;
    }
    for (const PubVector& v : kEdgeScalars)
    {
        u8 d[32];
        Hex(v.d, d, 32);
        P256PublicKey q{};
        EXPECT_TRUE(P256DerivePublicKey(d, &q));
        EXPECT_TRUE(Eq(q.x, v.x, 32));
        EXPECT_TRUE(Eq(q.y, v.y, 32));
        ++checked;
    }
    EXPECT_EQ(checked, 12u);

    // x((n-1) * Q) == x(-Q) == x(Q) for any valid peer Q.
    u8 nm1[32];
    Hex(kEdgeScalars[5].d, nm1, 32);
    P256PublicKey peer{};
    Hex(kEcdhVectors[0].peer_x, peer.x, 32);
    Hex(kEcdhVectors[0].peer_y, peer.y, 32);
    u8 shared[32] = {};
    EXPECT_TRUE(P256Ecdh(nm1, peer, shared));
    EXPECT_EQ(std::memcmp(shared, peer.x, 32), 0);
}

void TestP256InvalidCurve()
{
    u8 d[32];
    Hex(kEcdhVectors[0].d, d, 32);
    u8 shared[32];

    // Point on the twisted curve y^2 = x^3 - 3x + (b + 1): satisfies a
    // different curve equation, the classic invalid-curve probe.
    P256PublicKey twist{};
    Hex("0000000000000000000000000000000000000000000000000000000000000007", twist.x, 32);
    Hex("887520fb5ff3739df3e8e271acb5f7eb627b90d1322abca1735d39bbb3cf5a0b", twist.y, 32);
    EXPECT_FALSE(P256PublicKeyValid(twist));
    std::memset(shared, 0xA5, sizeof(shared));
    EXPECT_FALSE(P256Ecdh(d, twist, shared));

    // Valid x with the top bit of y flipped (off curve), and y == p
    // (non-canonical encoding of 0, rejected by the range check).
    P256PublicKey bad{};
    Hex(kEcdhVectors[1].peer_x, bad.x, 32);
    Hex(kEcdhVectors[1].peer_y, bad.y, 32);
    bad.y[0] ^= 0x80;
    EXPECT_FALSE(P256PublicKeyValid(bad));
    EXPECT_FALSE(P256Ecdh(d, bad, shared));
    P256PublicKey y_is_p{};
    Hex(kEcdhVectors[1].peer_x, y_is_p.x, 32);
    Hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", y_is_p.y, 32);
    EXPECT_FALSE(P256PublicKeyValid(y_is_p));
    EXPECT_FALSE(P256Ecdh(d, y_is_p, shared));

    // Out-of-range private keys fail before any point arithmetic.
    P256PublicKey peer{};
    Hex(kEcdhVectors[1].peer_x, peer.x, 32);
    Hex(kEcdhVectors[1].peer_y, peer.y, 32);
    u8 n[32];
    Hex("ffffffff00000000ffffffffffffffffbce6faadA7179e84f3b9cac2fc632551", n, 32);
    EXPECT_FALSE(P256Ecdh(n, peer, shared));
    u8 all_ff[32];
    std::memset(all_ff, 0xFF, sizeof(all_ff));
    EXPECT_FALSE(P256PrivateKeyValid(all_ff));
    EXPECT_FALSE(P256Ecdh(all_ff, peer, shared));
    // n + 1 differs from n only in the low byte: exercises the borrow chain.
    n[31] = 0x52;
    EXPECT_FALSE(P256PrivateKeyValid(n));
    // A scalar whose only nonzero byte is the most significant one.
    u8 top_only[32] = {};
    top_only[0] = 0x01;
    EXPECT_TRUE(P256PrivateKeyValid(top_only));
}

void TestHelpers()
{
    const u8 a[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    u8 b[16];
    std::memcpy(b, a, 16);
    EXPECT_TRUE(SmpEqual16(a, b));
    b[15] ^= 0x80;
    EXPECT_FALSE(SmpEqual16(a, b));
    u8 rev[16];
    SmpReverse(rev, a, 16);
    EXPECT_EQ(rev[0], 16);
    EXPECT_EQ(rev[15], 1);
}

} // namespace

int main()
{
    TestCmac();
    TestScFunctions();
    TestAhAndRpa();
    TestLegacy();
    TestP256();
    TestP256Vectors();
    TestP256InvalidCurve();
    TestHelpers();
    return duetos_host_test::finish_main("bt_smp_crypto");
}
