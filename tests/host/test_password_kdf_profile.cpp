// test_password_kdf_profile.cpp -- the cheap KDF profile is keyed on a boot
// self-test build under a hypervisor, never on hypervisor presence alone, and
// lazy migration re-hashes Argon2id records that are below today's defaults.
// arch::IsEmulator() is stubbed true (a production image running in a VM).

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "security/argon2id.h"
#include "security/blake2b.h"
#include "security/password_hash.h"
#include "util/build_config.h"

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

void TestProductionImageUnderVmmGetsProductionCost()
{
    static_assert(!duetos::core::kBootSelfTests, "this test models a production (non-self-test) build");
    sec::PasswordHashRecordV2 rec{};
    sec::PasswordHashCreateV2("vm-install", 10u, &rec);
    EXPECT_TRUE(rec.algorithm == sec::PasswordAlgorithm::Argon2id);
    EXPECT_EQ(rec.params.argon2id.memory_kib, 65536u);
    EXPECT_EQ(rec.params.argon2id.time_cost, 3u);
    EXPECT_EQ(rec.params.argon2id.parallelism, 1u);
    EXPECT_TRUE(sec::PasswordDefaultIterations() == sec::kPasswordDefaultIterations);
}

sec::PasswordHashRecordV2 MakeArgon2Record(const char* pw, u32 mem, u32 t)
{
    sec::PasswordHashRecordV2 r{};
    r.version = sec::kPasswordRecordV2Version;
    r.algorithm = sec::PasswordAlgorithm::Argon2id;
    for (u32 i = 0; i < sec::kPasswordSaltBytes; ++i)
        r.salt[i] = static_cast<u8>(0x31u + i);
    r.params.argon2id.memory_kib = mem;
    r.params.argon2id.time_cost = t;
    r.params.argon2id.parallelism = 1;
    r.params.argon2id.reserved = 0;
    sec::Argon2idParamsRuntime p{};
    p.memory_kib = mem;
    p.time_cost = t;
    p.parallelism = 1;
    p.tag_len = sec::kPasswordHashBytes;
    const bool ok = sec::Argon2idDerive(reinterpret_cast<const u8*>(pw), static_cast<u32>(std::strlen(pw)), r.salt,
                                        sec::kPasswordSaltBytes, nullptr, 0, nullptr, 0, p, r.hash);
    EXPECT_TRUE(ok);
    return r;
}

void TestWeakArgon2idRecordIsRehashed()
{
    const char* pw = "weak-record-pw";
    const u32 len = static_cast<u32>(std::strlen(pw));
    sec::PasswordHashRecordV2 rec = MakeArgon2Record(pw, 64u, 2u);
    bool upgraded = false;
    EXPECT_TRUE(sec::PasswordHashVerifyAndMigrateV2(pw, len, &rec, &upgraded));
    EXPECT_TRUE(upgraded);
    EXPECT_EQ(rec.params.argon2id.memory_kib, 65536u);
    EXPECT_EQ(rec.params.argon2id.time_cost, 3u);
    EXPECT_TRUE(sec::PasswordHashVerifyV2(pw, len, rec));

    // A record already at the defaults is left alone (same salt, no upgrade).
    const sec::PasswordHashRecordV2 before = rec;
    upgraded = true;
    EXPECT_TRUE(sec::PasswordHashVerifyAndMigrateV2(pw, len, &rec, &upgraded));
    EXPECT_FALSE(upgraded);
    EXPECT_TRUE(std::memcmp(before.salt, rec.salt, sizeof(rec.salt)) == 0);

    // A wrong password never upgrades.
    sec::PasswordHashRecordV2 weak = MakeArgon2Record(pw, 64u, 2u);
    upgraded = true;
    EXPECT_FALSE(sec::PasswordHashVerifyAndMigrateV2("nope", 4u, &weak, &upgraded));
    EXPECT_FALSE(upgraded);
    EXPECT_EQ(weak.params.argon2id.memory_kib, 64u);
}

void TestBelowDefaultsTruthTable()
{
    const sec::Argon2idParams d = sec::PasswordArgon2idDefaults();
    EXPECT_EQ(d.memory_kib, 65536u);
    EXPECT_EQ(d.time_cost, 3u);

    sec::PasswordHashRecordV2 pb{};
    pb.version = sec::kPasswordRecordV2Version;
    pb.algorithm = sec::PasswordAlgorithm::Pbkdf2HmacSha256;
    pb.params.pbkdf2.iterations = 2'000'000u; // any PBKDF2 record is below
    EXPECT_TRUE(sec::PasswordHashBelowDefaults(pb));

    sec::PasswordHashRecordV2 a{};
    a.version = sec::kPasswordRecordV2Version;
    a.algorithm = sec::PasswordAlgorithm::Argon2id;
    a.params.argon2id = d;
    EXPECT_FALSE(sec::PasswordHashBelowDefaults(a)); // equal
    a.params.argon2id.memory_kib = d.memory_kib - 1u;
    EXPECT_TRUE(sec::PasswordHashBelowDefaults(a)); // lower memory
    a.params.argon2id = d;
    a.params.argon2id.time_cost = d.time_cost - 1u;
    EXPECT_TRUE(sec::PasswordHashBelowDefaults(a)); // lower time
    a.params.argon2id = d;
    a.params.argon2id.memory_kib = d.memory_kib / 2u;
    a.params.argon2id.time_cost = d.time_cost + 1u;
    EXPECT_FALSE(sec::PasswordHashBelowDefaults(a)); // higher time is not strictly dominated
    a.params.argon2id.memory_kib = d.memory_kib * 2u;
    a.params.argon2id.time_cost = d.time_cost + 1u;
    EXPECT_FALSE(sec::PasswordHashBelowDefaults(a)); // stronger is never re-hashed down
}

void TestDecoyIsDefaultCostArgon2id()
{
    sec::PasswordHashRecordV2 decoy{};
    sec::PasswordHashCreateDecoyV2(&decoy);
    const sec::Argon2idParams d = sec::PasswordArgon2idDefaults();
    EXPECT_TRUE(decoy.algorithm == sec::PasswordAlgorithm::Argon2id);
    EXPECT_EQ(decoy.params.argon2id.memory_kib, d.memory_kib);
    EXPECT_EQ(decoy.params.argon2id.time_cost, d.time_cost);
    EXPECT_FALSE(sec::PasswordHashBelowDefaults(decoy));
    EXPECT_FALSE(sec::PasswordHashVerifyV2("", 0u, decoy));
}

} // namespace

int main()
{
    TestProductionImageUnderVmmGetsProductionCost();
    TestWeakArgon2idRecordIsRehashed();
    TestBelowDefaultsTruthTable();
    TestDecoyIsDefaultCostArgon2id();
    return finish_main("password_kdf_profile");
}
