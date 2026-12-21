// test_auth_argon2_v2.cpp — hosted unit test for kernel Argon2id (RFC 9106),
// V1 PBKDF2 / V2 Argon2id PasswordHashRecord dispatch, lazy migration, and
// corrupted/oversized parameter rejection.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "security/argon2id.h"
#include "security/blake2b.h"
#include "security/password_hash.h"

#include <chrono>
#include <cstdlib>
#include <cstring>

namespace
{

duetos::u64 g_prng_state = 0x9E3779B97F4A7C15ULL;

duetos::u64 NextRand64()
{
    g_prng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_prng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

} // namespace

namespace duetos::arch
{

bool IsEmulator()
{
    return true;
}

} // namespace duetos::arch

namespace duetos::core
{

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr)
        return;
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = static_cast<u8>(NextRand64() >> 8);
}

void Log(LogLevel, const char*, const char*, const char*, u32) {}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

} // namespace duetos::core

namespace duetos::sched
{

void SchedYield() {}

} // namespace duetos::sched

namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    return std::malloc(static_cast<std::size_t>(bytes));
}

void KFree(void* ptr)
{
    std::free(ptr);
}

} // namespace duetos::mm

using namespace duetos_host_test;
namespace sec = duetos::security;

using duetos::u32;
using duetos::u8;

namespace
{

void TestKernelSelfTests()
{
    g_crypto_serial.clear();
    sec::Blake2bSelfTest();
    sec::Argon2idSelfTest();
    sec::PasswordHashSelfTest();
    sec::PasswordHashV2SelfTest();
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[password-v2] self-test: PASS") != std::string::npos);
}

void TestV1WrapAndLazyMigration()
{
    u8 salt[sec::kPasswordSaltBytes]{};
    for (u32 i = 0; i < sec::kPasswordSaltBytes; ++i)
        salt[i] = static_cast<u8>(0x5Au ^ i);

    const char* pw = "hunter2-migrates";
    const u32 pw_len = static_cast<u32>(std::strlen(pw));

    sec::PasswordHashRecord v1{};
    sec::PasswordHashCreateExplicit(pw, pw_len, salt, 1000u, &v1);
    EXPECT_TRUE(sec::PasswordHashVerify(pw, pw_len, v1));
    EXPECT_FALSE(sec::PasswordHashVerify("wrong-password", 14u, v1));

    sec::PasswordHashRecordV2 rec{};
    sec::PasswordHashWrapV1AsV2(v1, &rec);
    EXPECT_EQ(rec.version, sec::kPasswordRecordV2Version);
    EXPECT_EQ(static_cast<u32>(rec.algorithm), static_cast<u32>(sec::PasswordAlgorithm::Pbkdf2HmacSha256));
    EXPECT_EQ(rec.params.pbkdf2.iterations, 1000u);
    EXPECT_TRUE(sec::PasswordHashVerifyV2(pw, pw_len, rec));

    // Wrong password must NOT verify and must NOT mutate or upgrade the record.
    const sec::PasswordHashRecordV2 pre_snapshot = rec;
    bool upgraded = true;
    EXPECT_FALSE(sec::PasswordHashVerifyAndMigrateV2("wrong-password", 14u, &rec, &upgraded));
    EXPECT_FALSE(upgraded);
    EXPECT_EQ(std::memcmp(&rec, &pre_snapshot, sizeof(rec)), 0);

    // Correct password triggers lazy migration to Argon2id.
    EXPECT_TRUE(sec::PasswordHashVerifyAndMigrateV2(pw, pw_len, &rec, &upgraded));
    EXPECT_TRUE(upgraded);
    EXPECT_EQ(rec.version, sec::kPasswordRecordV2Version);
    EXPECT_EQ(static_cast<u32>(rec.algorithm), static_cast<u32>(sec::PasswordAlgorithm::Argon2id));
    EXPECT_EQ(rec.params.argon2id.reserved, 0u);
    EXPECT_TRUE(sec::PasswordHashVerifyV2(pw, pw_len, rec));
    EXPECT_FALSE(sec::PasswordHashVerifyV2("wrong-password", 14u, rec));

    // Subsequent login verifies through Argon2id without re-migrating.
    const sec::PasswordHashRecordV2 post_snapshot = rec;
    EXPECT_TRUE(sec::PasswordHashVerifyAndMigrateV2(pw, pw_len, &rec, &upgraded));
    EXPECT_FALSE(upgraded);
    EXPECT_EQ(std::memcmp(&rec, &post_snapshot, sizeof(rec)), 0);
}

void TestCorruptedAndOversizedParamsRejected()
{
    const char* pw = "argon2id-hardening";
    const u32 pw_len = static_cast<u32>(std::strlen(pw));

    sec::PasswordHashRecordV2 base{};
    sec::PasswordHashCreateV2(pw, pw_len, &base);
    EXPECT_EQ(static_cast<u32>(base.algorithm), static_cast<u32>(sec::PasswordAlgorithm::Argon2id));
    EXPECT_TRUE(sec::PasswordHashVerifyV2(pw, pw_len, base));

    // Null pointer with non-zero length must fail closed without dereferencing.
    EXPECT_FALSE(sec::PasswordHashVerifyV2(nullptr, 4u, base));

    // Corrupt salt / hash bytes.
    {
        sec::PasswordHashRecordV2 bad = base;
        bad.hash[31] ^= 0x80u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
    }
    {
        sec::PasswordHashRecordV2 bad = base;
        bad.salt[0] ^= 0x01u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
    }

    // Wrong version or unknown algorithm.
    {
        sec::PasswordHashRecordV2 bad = base;
        bad.version = 1u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
        bad.version = 3u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
        bad.version = sec::kPasswordRecordV2Version;
        bad.algorithm = static_cast<sec::PasswordAlgorithm>(99u);
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
    }

    // Non-zero reserved fields must fail closed on both Argon2id and PBKDF2.
    {
        sec::PasswordHashRecordV2 bad = base;
        bad.params.argon2id.reserved = 1u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));
    }
    {
        sec::PasswordHashRecord v1{};
        u8 salt[sec::kPasswordSaltBytes]{1};
        sec::PasswordHashCreateExplicit(pw, pw_len, salt, 100u, &v1);
        sec::PasswordHashRecordV2 bad_pbkdf2{};
        sec::PasswordHashWrapV1AsV2(v1, &bad_pbkdf2);
        bad_pbkdf2.params.pbkdf2.reserved[1] = 1u;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad_pbkdf2));
    }

    // Oversized / zero / integer-overflow Argon2id parameters.
    const auto expect_argon2_reject = [&](u32 mem, u32 t, u32 p)
    {
        sec::PasswordHashRecordV2 bad = base;
        bad.params.argon2id.memory_kib = mem;
        bad.params.argon2id.time_cost = t;
        bad.params.argon2id.parallelism = p;
        EXPECT_FALSE(sec::PasswordHashVerifyV2(pw, pw_len, bad));

        u8 out[sec::kPasswordHashBytes]{};
        sec::Argon2idParamsRuntime rt{mem, t, p, sec::kPasswordHashBytes};
        EXPECT_FALSE(sec::Argon2idDerive(reinterpret_cast<const u8*>(pw), pw_len, base.salt, sec::kPasswordSaltBytes,
                                         nullptr, 0u, nullptr, 0u, rt, out));
    };

    expect_argon2_reject(64u, 2u, 0u);          // zero parallelism
    expect_argon2_reject(64u, 2u, 17u);         // parallelism > Max
    expect_argon2_reject(64u, 2u, 0x20000001u); // 8 * p 32-bit wraparound trap
    expect_argon2_reject(64u, 0u, 1u);          // zero time_cost
    expect_argon2_reject(64u, 65u, 1u);         // time_cost > Max
    expect_argon2_reject(64u, 0xFFFFFFFFu, 1u); // DoS pass loop
    expect_argon2_reject(0u, 2u, 1u);           // zero memory
    expect_argon2_reject(4u, 2u, 1u);           // memory < 8 * p
    expect_argon2_reject(16u, 2u, 4u);          // memory < 8 * 4
    expect_argon2_reject(65537u, 2u, 1u);       // memory > kArgon2idMaxMemKib

    // Boot-seed latency budget check on emulator floor (16 MiB / t=2, OD #7).
    const auto t0 = std::chrono::steady_clock::now();
    sec::PasswordHashRecordV2 timed{};
    sec::PasswordHashCreateV2("admin", 5u, &timed);
    EXPECT_TRUE(timed.params.argon2id.memory_kib >= 16384u);
    EXPECT_TRUE(sec::PasswordHashVerifyV2("admin", 5u, timed));
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_TRUE(elapsed_ms < 15000); // generous ceiling for 16 MiB/t=2 under ASan+UBSan
}

} // namespace

int main()
{
    TestKernelSelfTests();
    TestV1WrapAndLazyMigration();
    TestCorruptedAndOversizedParamsRejected();
    return finish_main("auth_argon2_v2");
}
