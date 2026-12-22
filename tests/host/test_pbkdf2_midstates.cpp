// test_pbkdf2_midstates.cpp - PBKDF2 hashes each HMAC key pad once per call,
// not once per iteration, and still derives the same keys.
//
// The real sha1.cpp / sha256.cpp are compiled into this file under other
// names, and the names pbkdf2.cpp and hmac.cpp link against are counters in
// front of them. Every compression is visible from the public context: one
// each time the 64-byte buffer fills, one or two for the final padding.

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"

#include <cstdint>

#define Sha1Init RealSha1Init
#define Sha1Update RealSha1Update
#define Sha1Final RealSha1Final
#define Sha1Hash RealSha1Hash
#define Sha1SelfTest RealSha1SelfTest
#include "../../kernel/crypto/sha1.cpp"
#undef Sha1Init
#undef Sha1Update
#undef Sha1Final
#undef Sha1Hash
#undef Sha1SelfTest

#define Sha256Init RealSha256Init
#define Sha256Update RealSha256Update
#define Sha256Final RealSha256Final
#define Sha256Hash RealSha256Hash
#define Sha256SelfTest RealSha256SelfTest
#include "../../kernel/crypto/sha256.cpp"
#undef Sha256Init
#undef Sha256Update
#undef Sha256Final
#undef Sha256Hash
#undef Sha256SelfTest

namespace
{
std::uint64_t g_compressions = 0;
} // namespace

namespace duetos::crypto
{

void Sha1Init(Sha1Ctx& ctx)
{
    RealSha1Init(ctx);
}
void Sha1Update(Sha1Ctx& ctx, const u8* data, u32 length)
{
    g_compressions += (ctx.buffered_bytes + std::uint64_t{length}) / 64u;
    RealSha1Update(ctx, data, length);
}
void Sha1Final(Sha1Ctx& ctx, u8 out[kSha1DigestBytes])
{
    g_compressions += ctx.buffered_bytes + 9u > 64u ? 2u : 1u;
    RealSha1Final(ctx, out);
}
void Sha1Hash(const u8* data, u32 length, u8 out[kSha1DigestBytes])
{
    Sha1Ctx ctx;
    Sha1Init(ctx);
    Sha1Update(ctx, data, length);
    Sha1Final(ctx, out);
}

void Sha256Init(Sha256Ctx& ctx)
{
    RealSha256Init(ctx);
}
void Sha256Update(Sha256Ctx& ctx, const u8* data, u32 length)
{
    g_compressions += (ctx.buffered_bytes + std::uint64_t{length}) / 64u;
    RealSha256Update(ctx, data, length);
}
void Sha256Final(Sha256Ctx& ctx, u8 out[kSha256DigestBytes])
{
    g_compressions += ctx.buffered_bytes + 9u > 64u ? 2u : 1u;
    RealSha256Final(ctx, out);
}
void Sha256Hash(const u8* data, u32 length, u8 out[kSha256DigestBytes])
{
    Sha256Ctx ctx;
    Sha256Init(ctx);
    Sha256Update(ctx, data, length);
    Sha256Final(ctx, out);
}

} // namespace duetos::crypto

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace
{

using namespace duetos;
using namespace duetos::crypto;

const u8* Bytes(const char* s)
{
    return reinterpret_cast<const u8*>(s);
}

void TestCompressionCount()
{
    u8 password[200];
    for (u32 i = 0; i < sizeof(password); ++i)
        password[i] = static_cast<u8>(i + 1u);
    u8 dk[80];

    // 1000 iterations need 2 compressions each, plus the pads and the salt.
    g_compressions = 0;
    EXPECT_TRUE(Pbkdf2HmacSha256(password, 16, Bytes("0123456789abcdef"), 16, 1000, dk, 32));
    std::printf("PBKDF2-SHA256, 1000 iterations, 32 bytes: %llu compressions\n",
                static_cast<unsigned long long>(g_compressions));
    EXPECT_TRUE(g_compressions >= 2000u);
    EXPECT_TRUE(g_compressions <= 2010u);

    // The pads are shared by all output blocks, and a long password is hashed
    // once (SPAKE2+ asks for 80 bytes, three blocks).
    g_compressions = 0;
    EXPECT_TRUE(Pbkdf2HmacSha256(password, 200, Bytes("salt"), 4, 1000, dk, 80));
    EXPECT_TRUE(g_compressions >= 6000u);
    EXPECT_TRUE(g_compressions <= 6010u);

    // A WPA2 join: 4096 iterations, two SHA-1 blocks.
    g_compressions = 0;
    WpaPmkDerive("correct horse battery", "home", 4, dk);
    std::printf("WPA2 PMK: %llu compressions\n", static_cast<unsigned long long>(g_compressions));
    EXPECT_TRUE(g_compressions >= 16384u);
    EXPECT_TRUE(g_compressions <= 16390u);
}

// RFC 6070 (SHA-1) and RFC 7914 section 11 (SHA-256).
void TestPublishedVectors()
{
    u8 dk[64];
    const u8 rfc6070_4096[20] = {0x4B, 0x00, 0x79, 0x01, 0xB7, 0x65, 0x48, 0x9A, 0xBE, 0xAD,
                                 0x49, 0xD9, 0x26, 0xF7, 0x21, 0xD0, 0x65, 0xA4, 0x29, 0xC1};
    EXPECT_TRUE(Pbkdf2HmacSha1(Bytes("password"), 8, Bytes("salt"), 4, 4096, dk, 20));
    EXPECT_EQ(std::memcmp(dk, rfc6070_4096, 20), 0);
    const u8 rfc6070_two_blocks[25] = {0x3D, 0x2E, 0xEC, 0x4F, 0xE4, 0x1C, 0x84, 0x9B, 0x80, 0xC8, 0xD8, 0x36, 0x62,
                                       0xC0, 0xE4, 0x4A, 0x8B, 0x29, 0x1A, 0x96, 0x4C, 0xF2, 0xF0, 0x70, 0x38};
    EXPECT_TRUE(Pbkdf2HmacSha1(Bytes("passwordPASSWORDpassword"), 24, Bytes("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 36,
                               4096, dk, 25));
    EXPECT_EQ(std::memcmp(dk, rfc6070_two_blocks, 25), 0);
    const u8 rfc7914_80000[64] = {0x4D, 0xDC, 0xD8, 0xF6, 0x0B, 0x98, 0xBE, 0x21, 0x83, 0x0C, 0xEE, 0x5E, 0xF2,
                                  0x27, 0x01, 0xF9, 0x64, 0x1A, 0x44, 0x18, 0xD0, 0x4C, 0x04, 0x14, 0xAE, 0xFF,
                                  0x08, 0x87, 0x6B, 0x34, 0xAB, 0x56, 0xA1, 0xD4, 0x25, 0xA1, 0x22, 0x58, 0x33,
                                  0x54, 0x9A, 0xDB, 0x84, 0x1B, 0x51, 0xC9, 0xB3, 0x17, 0x6A, 0x27, 0x2B, 0xDE,
                                  0xBB, 0xA1, 0xD0, 0x78, 0x47, 0x8F, 0x62, 0xB3, 0x97, 0xF3, 0x3C, 0x8D};
    EXPECT_TRUE(Pbkdf2HmacSha256(Bytes("Password"), 8, Bytes("NaCl"), 4, 80000, dk, 64));
    EXPECT_EQ(std::memcmp(dk, rfc7914_80000, 64), 0);
}

// RFC 2898 as written: a whole HMAC per iteration.
template <u32 kDigest, typename Hmac>
void NaivePbkdf2(Hmac hmac, const u8* password, u32 password_len, u32 iterations, u8* out, u32 out_len)
{
    for (u32 block = 1; (block - 1u) * kDigest < out_len; ++block)
    {
        u8 msg[8] = {'s', 'a', 'l', 't', 0, 0, 0, static_cast<u8>(block)};
        u8 u[kDigest];
        u8 t[kDigest];
        hmac(password, password_len, msg, 8, u);
        std::memcpy(t, u, kDigest);
        for (u32 j = 1; j < iterations; ++j)
        {
            u8 next[kDigest];
            hmac(password, password_len, u, kDigest, next);
            std::memcpy(u, next, kDigest);
            for (u32 i = 0; i < kDigest; ++i)
                t[i] = static_cast<u8>(t[i] ^ u[i]);
        }
        for (u32 i = 0; i < kDigest && (block - 1u) * kDigest + i < out_len; ++i)
            out[(block - 1u) * kDigest + i] = t[i];
    }
}

// Password lengths around the 64-byte block, where HMAC changes how it takes
// the key.
void TestAgainstNaiveForm()
{
    u8 password[200];
    for (u32 i = 0; i < sizeof(password); ++i)
        password[i] = static_cast<u8>(i * 7u + 3u);
    const u32 kLengths[] = {0, 63, 64, 65, 200};
    for (const u32 len : kLengths)
    {
        u8 want[70] = {};
        u8 got[70] = {};
        NaivePbkdf2<20>(HmacSha1, password, len, 5, want, sizeof(want));
        EXPECT_TRUE(Pbkdf2HmacSha1(password, len, Bytes("salt"), 4, 5, got, sizeof(got)));
        EXPECT_EQ(std::memcmp(got, want, sizeof(want)), 0);
        NaivePbkdf2<32>(HmacSha256, password, len, 5, want, sizeof(want));
        EXPECT_TRUE(Pbkdf2HmacSha256(password, len, Bytes("salt"), 4, 5, got, sizeof(got)));
        EXPECT_EQ(std::memcmp(got, want, sizeof(want)), 0);
    }
}

} // namespace

int main()
{
    TestCompressionCount();
    TestPublishedVectors();
    TestAgainstNaiveForm();
    return ::duetos_host_test::finish_main("pbkdf2_midstates");
}
