// VolatileZero clears exactly the bytes it is given, in 8-byte stores where
// the buffer allows, and the SHA family wipes its message schedule once per
// Update call instead of once per input block.
//
// Built with DUETOS_WIPE_HOST_COUNT, which makes VolatileZero count.

#include "host_test_helper.h"

#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"

#include <cstring>
#include <vector>

// A wrong known answer lands here.
namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "panic %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace crypto = duetos::crypto;

namespace
{

void ExactBytesBecomeZero()
{
    constexpr u32 kGuard = 16;
    for (u32 offset = 0; offset < 8; ++offset)
    {
        for (u32 len = 0; len <= 65; ++len)
        {
            alignas(8) u8 buf[kGuard + 8 + 65 + kGuard];
            std::memset(buf, 0xA5, sizeof(buf));
            crypto::VolatileZero(buf + kGuard + offset, len);
            for (u32 i = 0; i < sizeof(buf); ++i)
            {
                const bool wiped = i >= kGuard + offset && i < kGuard + offset + len;
                if (buf[i] != (wiped ? 0 : 0xA5))
                {
                    std::fprintf(stderr, "offset %u len %u byte %u is 0x%02x\n", offset, len, i, buf[i]);
                    EXPECT_TRUE(false);
                    return;
                }
            }
        }
    }
}

void AlignedBlocksUseWordStores()
{
    alignas(8) u8 buf[256];
    std::memset(buf, 0xA5, sizeof(buf));
    crypto::g_wipeHostStores = 0;
    crypto::VolatileZero(buf, sizeof(buf));
    EXPECT_EQ(crypto::g_wipeHostStores, static_cast<u64>(32));
}

// Hash 1 MiB in one Update: the wiping asked for must not grow with the input.
// The digest must equal the one of the same input fed in uneven pieces.
template <typename Ctx, u32 kDigest>
void OneWipePerUpdate(const char* name, void (*init)(Ctx&), void (*update)(Ctx&, const u8*, u32),
                      void (*final)(Ctx&, u8*))
{
    std::vector<u8> input(1u << 20);
    for (size_t i = 0; i < input.size(); ++i)
        input[i] = static_cast<u8>(i * 31u + (i >> 8));

    Ctx ctx;
    init(ctx);
    crypto::g_wipeHostBytes = 0;
    update(ctx, input.data(), static_cast<u32>(input.size()));
    if (crypto::g_wipeHostBytes > 4096u)
        std::fprintf(stderr, "%s: Update asked to wipe %llu bytes\n", name,
                     static_cast<unsigned long long>(crypto::g_wipeHostBytes));
    EXPECT_TRUE(crypto::g_wipeHostBytes <= 4096u);
    u8 whole[kDigest];
    final(ctx, whole);

    init(ctx);
    size_t at = 0;
    for (size_t step = 1; at < input.size(); step = step * 3 + 1)
    {
        const size_t take = step < input.size() - at ? step : input.size() - at;
        update(ctx, input.data() + at, static_cast<u32>(take));
        at += take;
    }
    u8 pieces[kDigest];
    final(ctx, pieces);
    EXPECT_EQ(std::memcmp(whole, pieces, kDigest), 0);
}

} // namespace

int main()
{
    ExactBytesBecomeZero();
    AlignedBlocksUseWordStores();

    // Known-answer checks; each panics on a wrong digest.
    crypto::Sha1SelfTest();
    crypto::Sha256SelfTest();
    crypto::Sha384SelfTest();
    crypto::Sha512SelfTest();

    OneWipePerUpdate<crypto::Sha1Ctx, crypto::kSha1DigestBytes>("sha1", &crypto::Sha1Init, &crypto::Sha1Update,
                                                                &crypto::Sha1Final);
    OneWipePerUpdate<crypto::Sha256Ctx, crypto::kSha256DigestBytes>("sha256", &crypto::Sha256Init,
                                                                    &crypto::Sha256Update, &crypto::Sha256Final);
    OneWipePerUpdate<crypto::Sha384Ctx, crypto::kSha384DigestBytes>("sha384", &crypto::Sha384Init,
                                                                    &crypto::Sha384Update, &crypto::Sha384Final);
    OneWipePerUpdate<crypto::Sha512Ctx, crypto::kSha512DigestBytes>("sha512", &crypto::Sha512Init,
                                                                    &crypto::Sha512Update, &crypto::Sha512Final);
    return ::duetos_host_test::finish_main("crypto_wipe");
}
