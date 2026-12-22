// Covers: kernel/crypto/ghash.h through kernel/crypto/aes_gcm.cpp (cpu-ghash-ctmul64):
//   - the published AES-128-GCM vectors with several blocks, additional data, and partial blocks;
//   - every block product equals the former bit-by-bit multiplication, kept here as the reference;
//   - GHASH is at least five times as fast as that reference (not checked under the thread sanitizer).
//
// A GCM call with additional data and no plaintext does nothing but GHASH and two AES blocks, so the public interface
// is enough to test GHASH alone: S = tag XOR E_K(J0).

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "log/klog.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace
{

using namespace duetos;
using namespace duetos::crypto;

// The thread sanitizer instruments every access to the Ghash object, but not the reference's locals: the ratio then
// measures the sanitizer (about 5.5 on an idle machine). ASan+UBSan leaves it at about 20.
#if defined(__SANITIZE_THREAD__)
constexpr bool kCheckSpeedFloor = false;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
constexpr bool kCheckSpeedFloor = false;
#else
constexpr bool kCheckSpeedFloor = true;
#endif
#else
constexpr bool kCheckSpeedFloor = true;
#endif

// SP 800-38D 6.3, bit by bit: the multiplication the kernel used before.
void ReferenceMul(u8 z[16], const u8 x[16], const u8 y[16])
{
    u8 v[16];
    std::memcpy(v, x, 16);
    std::memset(z, 0, 16);
    for (u32 byte = 0; byte < 16; ++byte)
    {
        for (u32 bit = 0; bit < 8; ++bit)
        {
            const u8 mask = static_cast<u8>(0u - ((y[byte] >> (7 - bit)) & 1u));
            for (u32 i = 0; i < 16; ++i)
                z[i] = static_cast<u8>(z[i] ^ (v[i] & mask));
            const u8 lsb = static_cast<u8>(v[15] & 1u);
            for (u32 i = 16; i-- > 1;)
                v[i] = static_cast<u8>((v[i] >> 1) | ((v[i - 1] & 1u) << 7));
            v[0] >>= 1;
            v[0] = static_cast<u8>(v[0] ^ (0xE1u & (0u - lsb)));
        }
    }
}

void ReferenceBlock(u8 y[16], const u8 h[16], const u8* x)
{
    u8 t[16];
    for (u32 i = 0; i < 16; ++i)
        y[i] = static_cast<u8>(y[i] ^ x[i]);
    ReferenceMul(t, y, h);
    std::memcpy(y, t, 16);
}

std::vector<u8> ReferenceGhash(const u8 h[16], const std::vector<u8>& aad)
{
    std::vector<u8> y(16, 0);
    std::vector<u8> padded = aad;
    padded.resize((aad.size() + 15) / 16 * 16, 0);
    for (size_t off = 0; off < padded.size(); off += 16)
        ReferenceBlock(y.data(), h, padded.data() + off);
    u8 lengths[16] = {};
    const u64 bits = u64(aad.size()) * 8;
    for (u32 i = 0; i < 8; ++i)
        lengths[i] = static_cast<u8>(bits >> (56 - 8 * i));
    ReferenceBlock(y.data(), h, lengths);
    return y;
}

struct Key
{
    u8 key[16];
    u8 h[16] = {};
    u8 ej0[16] = {};

    explicit Key(std::mt19937_64& rng)
    {
        for (u8& b : key)
            b = static_cast<u8>(rng());
        AesCtx ctx{};
        AesKeyExpand128(ctx, key);
        AesEncryptBlock(ctx, h, h);
        ej0[15] = 1;
        AesEncryptBlock(ctx, ej0, ej0);
    }
};

std::vector<u8> KernelGhash(const Key& k, const std::vector<u8>& aad)
{
    const u8 iv[12] = {};
    std::vector<u8> tag(16);
    EXPECT_TRUE(AesGcm128Encrypt(k.key, iv, aad.data(), static_cast<u32>(aad.size()), nullptr, 0, nullptr, tag.data()));
    for (u32 i = 0; i < 16; ++i)
        tag[i] = static_cast<u8>(tag[i] ^ k.ej0[i]);
    return tag;
}

std::vector<u8> Hex(const char* s)
{
    std::vector<u8> out;
    for (; s[0] != '\0'; s += 2)
        out.push_back(static_cast<u8>(std::stoul(std::string(s, 2), nullptr, 16)));
    return out;
}

// McGrew & Viega, "The Galois/Counter Mode of Operation", appendix B, test cases 3 and 4 (SP 800-38D's own examples).
void TestPublishedVectors()
{
    const std::vector<u8> key = Hex("feffe9928665731c6d6a8f9467308308");
    const std::vector<u8> iv = Hex("cafebabefacedbaddecaf888");
    const std::vector<u8> pt = Hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                                   "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
    const std::vector<u8> ct = Hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                                   "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985");
    const std::vector<u8> aad = Hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    const std::vector<u8> tag3 = Hex("4d5c2af327cd64a62cf35abd2ba6fab4");
    const std::vector<u8> tag4 = Hex("5bc94fbc3221a5db94fae95ae7121a47");

    std::vector<u8> out(64);
    std::vector<u8> tag(16);
    EXPECT_TRUE(AesGcm128Encrypt(key.data(), iv.data(), nullptr, 0, pt.data(), 64, out.data(), tag.data()));
    EXPECT_TRUE(out == ct);
    EXPECT_TRUE(tag == tag3);
    // Case 4: 60 bytes and 20 bytes of additional data, both ending in a partial block.
    EXPECT_TRUE(AesGcm128Encrypt(key.data(), iv.data(), aad.data(), 20, pt.data(), 60, out.data(), tag.data()));
    EXPECT_TRUE(std::memcmp(out.data(), ct.data(), 60) == 0);
    EXPECT_TRUE(tag == tag4);
    EXPECT_TRUE(AesGcm128Decrypt(key.data(), iv.data(), aad.data(), 20, ct.data(), 60, tag4.data(), out.data()));
    EXPECT_TRUE(std::memcmp(out.data(), pt.data(), 60) == 0);
    for (u32 bit = 0; bit < 128; ++bit)
    {
        std::vector<u8> bad = tag4;
        bad[bit / 8] = static_cast<u8>(bad[bit / 8] ^ (1u << (bit % 8)));
        EXPECT_FALSE(AesGcm128Decrypt(key.data(), iv.data(), aad.data(), 20, ct.data(), 60, bad.data(), out.data()));
    }
}

void TestAgainstReference()
{
    std::mt19937_64 rng(20261221u);
    u32 blocks = 0;
    // Random data, 100 000 block products over 200 keys.
    for (u32 round = 0; round < 200; ++round)
    {
        const Key k(rng);
        std::vector<u8> data(500 * 16);
        for (u8& b : data)
            b = static_cast<u8>(rng());
        EXPECT_TRUE(KernelGhash(k, data) == ReferenceGhash(k.h, data));
        blocks += 500;
    }
    EXPECT_EQ(blocks, 100000u);
    // Sparse and dense operands, where a lost carry or a wrong reduction would hide from random data; every length.
    const Key k(rng);
    for (u32 bit = 0; bit < 128; ++bit)
    {
        std::vector<u8> one(16, 0);
        one[bit / 8] = static_cast<u8>(0x80u >> (bit % 8));
        EXPECT_TRUE(KernelGhash(k, one) == ReferenceGhash(k.h, one));
        for (u8& b : one)
            b = static_cast<u8>(~b);
        EXPECT_TRUE(KernelGhash(k, one) == ReferenceGhash(k.h, one));
    }
    for (u32 len = 0; len < 80; ++len)
    {
        const std::vector<u8> data(len, 0xFF);
        EXPECT_TRUE(KernelGhash(k, data) == ReferenceGhash(k.h, data));
    }
}

template <typename F> void KeepBestSeconds(double& best, F&& run)
{
    const auto start = std::chrono::steady_clock::now();
    run();
    const std::chrono::duration<double> took = std::chrono::steady_clock::now() - start;
    best = took.count() < best ? took.count() : best;
}

void TestFasterThanReference()
{
    std::mt19937_64 rng(7u);
    const Key k(rng);
    const std::vector<u8> data(256 * 1024, 0x5A);
    std::vector<u8> a;
    std::vector<u8> b;
    // Alternate the two: a kernel run takes about a millisecond, and one busy moment would spoil them all in a row.
    double kernel = 1e9;
    double reference = 1e9;
    for (u32 i = 0; i < 20; ++i)
    {
        KeepBestSeconds(kernel, [&] { a = KernelGhash(k, data); });
        KeepBestSeconds(reference, [&] { b = ReferenceGhash(k.h, data); });
    }
    EXPECT_TRUE(a == b);
    const double ns = 1e9 / static_cast<double>(data.size());
    std::printf("GHASH: kernel %.2f ns/byte, bit by bit %.2f ns/byte, ratio %.1f (floor 5.0 %s)\n", kernel * ns,
                reference * ns, reference / kernel, kCheckSpeedFloor ? "checked" : "not checked");
    if (kCheckSpeedFloor)
        EXPECT_TRUE(reference / kernel >= 5.0);

    std::vector<u8> out(data.size());
    std::vector<u8> tag(16);
    const u8 iv[12] = {};
    double gcm = 1e9;
    for (u32 i = 0; i < 5; ++i)
    {
        KeepBestSeconds(gcm,
                        [&]
                        {
                            (void)AesGcm128Encrypt(k.key, iv, nullptr, 0, data.data(), static_cast<u32>(data.size()),
                                                   out.data(), tag.data());
                        });
    }
    std::printf("AES-128-GCM: %.2f ns/byte\n", gcm * ns);
}

} // namespace

int main()
{
    TestPublishedVectors();
    TestAgainstReference();
    TestFasterThanReference();
    return ::duetos_host_test::finish_main("ghash_ct");
}
