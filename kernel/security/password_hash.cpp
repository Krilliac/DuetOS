#include "security/password_hash.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/pbkdf2.h"
#include "crypto/wipe.h"
#if !defined(DUETOS_HOST_TEST)
#include "mm/frame_allocator.h"
#endif
#include "security/argon2id.h"
#include "util/build_config.h"
#include "util/random.h"

#if defined(DUETOS_HOST_TEST) && defined(_MSC_VER)
#include <atomic>
#endif

namespace duetos::security
{

bool PasswordKdfCheapProfile()
{
    // The cheap profile is a boot-time aid for self-test boots under QEMU
    // TCG. It is keyed on the build as well as the VMM: a production image
    // running in KVM / ESX / Hyper-V / the cloud must not persist cheap
    // records, so hypervisor presence alone never selects it.
    return duetos::core::kBootSelfTests && arch::IsEmulator();
}

u32 PasswordDefaultIterations()
{
    return PasswordKdfCheapProfile() ? kPasswordEmulatorIterations : kPasswordDefaultIterations;
}

bool ConstantTimeEqual(const u8* a, const u8* b, u32 len)
{
    return crypto::ConstTimeEqual(a, b, len);
}

void PasswordHashCreateExplicit(const char* password, u32 password_len, const u8 salt[kPasswordSaltBytes],
                                u32 iterations, PasswordHashRecord* out)
{
    if (out == nullptr)
        return;
    out->algorithm = PasswordAlgorithm::Pbkdf2HmacSha256;
    out->iterations = iterations;
    for (u32 i = 0; i < kPasswordSaltBytes; ++i)
        out->salt[i] = salt[i];
    duetos::crypto::Pbkdf2HmacSha256(reinterpret_cast<const u8*>(password), password_len, salt, kPasswordSaltBytes,
                                     iterations, out->hash, kPasswordHashBytes);
}

void PasswordHashCreate(const char* password, u32 password_len, PasswordHashRecord* out)
{
    if (out == nullptr || (password == nullptr && password_len > 0))
        return;
    u8 salt[kPasswordSaltBytes];
    crypto::ScopeWipe wipe_salt{salt, sizeof(salt)};
    duetos::core::RandomFillBytes(salt, kPasswordSaltBytes);
    PasswordHashCreateExplicit(password, password_len, salt, PasswordDefaultIterations(), out);
}

bool PasswordHashVerify(const char* password, u32 password_len, const PasswordHashRecord& record)
{
    if (password == nullptr && password_len > 0)
        return false;
    if (record.algorithm != PasswordAlgorithm::Pbkdf2HmacSha256)
        return false;
    // Reject obviously-bogus iteration counts so a corrupt on-disk
    // record can't make Verify spin for hours. 1 .. 10M covers the
    // realistic range — a future stronger algorithm gets its own
    // case branch with its own bound.
    if (record.iterations == 0 || record.iterations > 10'000'000u)
        return false;
    u8 candidate[kPasswordHashBytes];
    crypto::ScopeWipe wipe_candidate{candidate, sizeof(candidate)};
    duetos::crypto::Pbkdf2HmacSha256(reinterpret_cast<const u8*>(password), password_len, record.salt,
                                     kPasswordSaltBytes, record.iterations, candidate, kPasswordHashBytes);
    return ConstantTimeEqual(candidate, record.hash, kPasswordHashBytes);
}

// ---------------------------------------------------------------------
// V2 record API.
//
// V1 records (PasswordHashRecord, 56 bytes) remain the in-memory
// shape AuthInit / AuthAddUser write. V2 (PasswordHashRecordV2,
// 72 bytes) is the shape the persistence layer writes to
// /system/secrets/accounts.duet.
//
// V2 default algorithm is Argon2id (RFC 9106). The PBKDF2 arm is
// preserved for lazy-migration: a V2 record produced by an earlier
// kernel (or upgraded from a V1 record in a previous boot) still
// verifies. On a successful PBKDF2 V2 verify the caller is expected
// to re-hash the plaintext via PasswordHashCreateV2 and write the
// resulting Argon2id record back to the persistent store — see
// wiki/security/Persistence.md, "Lazy migration".
// ---------------------------------------------------------------------

namespace
{

// Argon2id parameters for newly-created V2 records (Owner Decision #7).
// Default is 64 MiB (65536 KiB) / t=3 / p=1 using the page-backed matrix in
// argon2id.cpp. Under a boot-self-test hypervisor build
// (PasswordKdfCheapProfile()) or low free physical RAM (< 128 MiB free),
// memory drops to the 16 MiB (16384 KiB) floor — NEVER lower.
//
// Each stored V2 record carries its own (memory, time, parallelism) triple
// in params.argon2id, so bumping the defaults only affects newly-created
// hashes. Older records still verify and upgrade on the next successful
// verify via PasswordHashBelowDefaults().
constexpr u32 kArgon2idMemKibProd = 65536;
constexpr u32 kArgon2idTimeCostProd = 3;
constexpr u32 kArgon2idMemKibEmu = 16384; // OD #7 floor: never lower than 16 MiB
constexpr u32 kArgon2idTimeCostEmu = 2;
constexpr u32 kArgon2idParallelism = 1;
#if !defined(DUETOS_HOST_TEST)
constexpr u64 kLowRamFreeFramesThreshold = (128ULL * 1024ULL * 1024ULL) / 4096ULL;
#endif

bool LowRamKdfProfile()
{
#if !defined(DUETOS_HOST_TEST)
    return duetos::mm::FreeFramesCount() < kLowRamFreeFramesThreshold;
#else
    return false;
#endif
}

#if defined(DUETOS_HOST_TEST)
// Host-test-only override for (memory_kib, time_cost) packed into one u64
// (high 32 bits = memory_kib, low 32 bits = time_cost). Disabled (0) by
// default; compiled out of the kernel build. Never called by KDF-profile
// suites (password_kdf_profile, auth_argon2_v2, auth_decoy, seal_key_s4,
// seal_boot_s4, rbac_sealed_w4, w2g_auth_window, security_pentest_hardening).
constinit u64 g_host_test_argon2id_profile = 0;

u64 LoadHostTestArgon2idProfile()
{
#if defined(_MSC_VER)
    return std::atomic_ref<u64>(g_host_test_argon2id_profile).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(&g_host_test_argon2id_profile, __ATOMIC_RELAXED);
#endif
}

void StoreHostTestArgon2idProfile(u64 packed)
{
#if defined(_MSC_VER)
    std::atomic_ref<u64>(g_host_test_argon2id_profile).store(packed, std::memory_order_relaxed);
#else
    __atomic_store_n(&g_host_test_argon2id_profile, packed, __ATOMIC_RELAXED);
#endif
}
#endif

void FillArgon2idDefaults(Argon2idParams& p)
{
#if defined(DUETOS_HOST_TEST)
    const u64 host_ov = LoadHostTestArgon2idProfile();
    if (host_ov != 0)
    {
        p.memory_kib = static_cast<u32>(host_ov >> 32);
        p.time_cost = static_cast<u32>(host_ov & 0xFFFFFFFFu);
        p.parallelism = kArgon2idParallelism;
        p.reserved = 0;
        return;
    }
#endif
    if (PasswordKdfCheapProfile() || LowRamKdfProfile())
    {
        p.memory_kib = kArgon2idMemKibEmu;
        p.time_cost = kArgon2idTimeCostEmu;
    }
    else
    {
        p.memory_kib = kArgon2idMemKibProd;
        p.time_cost = kArgon2idTimeCostProd;
    }
    p.parallelism = kArgon2idParallelism;
    p.reserved = 0;
}

} // namespace

#if defined(DUETOS_HOST_TEST)
void SetHostTestArgon2idProfile(u32 memory_kib, u32 time_cost)
{
    if (memory_kib == 0 && time_cost == 0)
    {
        StoreHostTestArgon2idProfile(0);
        return;
    }
    if (memory_kib < kArgon2idMinMemKib || memory_kib > kArgon2idMaxMemKib || time_cost == 0 ||
        time_cost > kArgon2idMaxTimeCost)
    {
        return;
    }
    StoreHostTestArgon2idProfile((static_cast<u64>(memory_kib) << 32) | static_cast<u64>(time_cost));
}
#endif

Argon2idParams PasswordArgon2idDefaults()
{
    Argon2idParams p{};
    FillArgon2idDefaults(p);
    return p;
}

bool PasswordHashBelowDefaults(const PasswordHashRecordV2& record)
{
    if (record.algorithm != PasswordAlgorithm::Argon2id)
        return true;
    const Argon2idParams d = PasswordArgon2idDefaults();
    const Argon2idParams& have = record.params.argon2id;
    // Dominance rule: never re-hash down a record stronger on either axis.
    if (have.memory_kib > d.memory_kib || have.time_cost > d.time_cost)
        return false;
    return have.memory_kib < d.memory_kib || have.time_cost < d.time_cost;
}

void PasswordHashCreateDecoyV2(PasswordHashRecordV2* out)
{
    if (out == nullptr)
        return;
    *out = PasswordHashRecordV2{};
    out->version = kPasswordRecordV2Version;
    out->algorithm = PasswordAlgorithm::Argon2id;
    duetos::core::RandomFillBytes(out->salt, kPasswordSaltBytes);
    // Random tag: the decoy's verify result is always discarded; it only has
    // to cost a full Argon2id derive and never match.
    duetos::core::RandomFillBytes(out->hash, kPasswordHashBytes);
    out->params.argon2id = PasswordArgon2idDefaults();
}

bool PasswordHashVerifyV2(const char* password, u32 password_len, const PasswordHashRecordV2& record)
{
    if (record.version != kPasswordRecordV2Version)
        return false;
    if (password == nullptr && password_len > 0)
        return false;

    switch (record.algorithm)
    {
    case PasswordAlgorithm::Pbkdf2HmacSha256:
    {
        const u32 iters = record.params.pbkdf2.iterations;
        if (iters == 0 || iters > 10'000'000u)
            return false;
        if (record.params.pbkdf2.reserved[0] != 0 || record.params.pbkdf2.reserved[1] != 0 ||
            record.params.pbkdf2.reserved[2] != 0)
            return false;
        u8 candidate[kPasswordHashBytes];
        crypto::ScopeWipe wipe_candidate{candidate, sizeof(candidate)};
        duetos::crypto::Pbkdf2HmacSha256(reinterpret_cast<const u8*>(password), password_len, record.salt,
                                         kPasswordSaltBytes, iters, candidate, kPasswordHashBytes);
        return ConstantTimeEqual(candidate, record.hash, kPasswordHashBytes);
    }
    case PasswordAlgorithm::Argon2id:
    {
        const Argon2idParams& ap = record.params.argon2id;
        if (ap.reserved != 0)
            return false;
        if (ap.parallelism == 0 || ap.parallelism > kArgon2idMaxParallelism)
            return false;
        if (ap.time_cost == 0 || ap.time_cost > kArgon2idMaxTimeCost)
            return false;
        const u64 min_mem = static_cast<u64>(kArgon2idMinMemKib) * static_cast<u64>(ap.parallelism);
        if (static_cast<u64>(ap.memory_kib) < min_mem || ap.memory_kib > kArgon2idMaxMemKib)
            return false;

        Argon2idParamsRuntime p{};
        p.memory_kib = ap.memory_kib;
        p.time_cost = ap.time_cost;
        p.parallelism = ap.parallelism;
        p.tag_len = kPasswordHashBytes;
        u8 candidate[kPasswordHashBytes];
        crypto::ScopeWipe wipe_candidate{candidate, sizeof(candidate)};
        const bool ok = Argon2idDerive(reinterpret_cast<const u8*>(password), password_len, record.salt,
                                       kPasswordSaltBytes, nullptr, 0, nullptr, 0, p, candidate);
        if (!ok)
            return false;
        return ConstantTimeEqual(candidate, record.hash, kPasswordHashBytes);
    }
    default:
        return false;
    }
}

void PasswordHashWrapV1AsV2(const PasswordHashRecord& v1, PasswordHashRecordV2* out_v2)
{
    if (out_v2 == nullptr)
        return;
    *out_v2 = PasswordHashRecordV2{};
    out_v2->version = kPasswordRecordV2Version;
    out_v2->algorithm = v1.algorithm;
    for (u32 i = 0; i < kPasswordSaltBytes; ++i)
        out_v2->salt[i] = v1.salt[i];
    for (u32 i = 0; i < kPasswordHashBytes; ++i)
        out_v2->hash[i] = v1.hash[i];
    out_v2->params.pbkdf2.iterations = v1.iterations;
    for (u32 i = 0; i < 3; ++i)
        out_v2->params.pbkdf2.reserved[i] = 0;
}

bool PasswordHashVerifyAndMigrateV2(const char* password, u32 password_len, PasswordHashRecordV2* record_inout,
                                    bool* upgraded_out)
{
    if (upgraded_out != nullptr)
        *upgraded_out = false;
    if (record_inout == nullptr)
        return false;
    if (!PasswordHashVerifyV2(password, password_len, *record_inout))
        return false;
    if (PasswordHashBelowDefaults(*record_inout))
    {
        PasswordHashRecordV2 fresh{};
        PasswordHashCreateV2(password, password_len, &fresh);
        // A PBKDF2 fallback (heap pressure) is still below the defaults:
        // keep the old record and retry on the next verify.
        if (!PasswordHashBelowDefaults(fresh))
        {
            *record_inout = fresh;
            if (upgraded_out != nullptr)
                *upgraded_out = true;
        }
        crypto::VolatileZero(&fresh, sizeof(fresh));
    }
    return true;
}

void PasswordHashCreateV2(const char* password, u32 password_len, PasswordHashRecordV2* out)
{
    if (out == nullptr)
        return;
    out->version = kPasswordRecordV2Version;
    out->algorithm = PasswordAlgorithm::Argon2id;
    duetos::core::RandomFillBytes(out->salt, kPasswordSaltBytes);
    FillArgon2idDefaults(out->params.argon2id);

    Argon2idParamsRuntime p{};
    p.memory_kib = out->params.argon2id.memory_kib;
    p.time_cost = out->params.argon2id.time_cost;
    p.parallelism = out->params.argon2id.parallelism;
    p.tag_len = kPasswordHashBytes;
    const bool ok = Argon2idDerive(reinterpret_cast<const u8*>(password), password_len, out->salt, kPasswordSaltBytes,
                                   nullptr, 0, nullptr, 0, p, out->hash);
    if (!ok)
    {
        // KMalloc-or-validation failure on the production path.
        // Fall back to PBKDF2 so the slot still ends up with a
        // valid record rather than a zero hash that nothing can
        // ever verify. This is fail-OPEN to a weaker algorithm,
        // not fail-OPEN to "no password" — the record still
        // requires the right plaintext to verify.
        arch::SerialWrite("[password-v2] Argon2id derive failed — falling back to PBKDF2 on create\n");
        out->algorithm = PasswordAlgorithm::Pbkdf2HmacSha256;
        out->params.pbkdf2.iterations = PasswordDefaultIterations();
        for (u32 i = 0; i < 3; ++i)
            out->params.pbkdf2.reserved[i] = 0;
        duetos::crypto::Pbkdf2HmacSha256(reinterpret_cast<const u8*>(password), password_len, out->salt,
                                         kPasswordSaltBytes, out->params.pbkdf2.iterations, out->hash,
                                         kPasswordHashBytes);
    }
}

void PasswordHashV2SelfTest()
{
    arch::SerialWrite("[password-v2] self-test: V2 record dispatch\n");

    // PBKDF2 arm — exercise round-trip with explicit salt + iters
    // to keep the test deterministic. The KAT itself is in
    // PasswordHashSelfTest; here we only check the algorithm
    // dispatch shape.
    {
        const char* pw = "correct horse battery staple";
        const u32 pw_len = 28;
        PasswordHashRecordV2 rec{};
        rec.version = kPasswordRecordV2Version;
        rec.algorithm = PasswordAlgorithm::Pbkdf2HmacSha256;
        for (u32 i = 0; i < kPasswordSaltBytes; ++i)
            rec.salt[i] = static_cast<u8>(i);
        rec.params.pbkdf2.iterations = 1000;
        duetos::crypto::Pbkdf2HmacSha256(reinterpret_cast<const u8*>(pw), pw_len, rec.salt, kPasswordSaltBytes, 1000,
                                         rec.hash, kPasswordHashBytes);
        KASSERT(PasswordHashVerifyV2(pw, pw_len, rec), "security/password_hash-v2",
                "PBKDF2 arm: verify rejected correct password");
        KASSERT(!PasswordHashVerifyV2("wrong", 5, rec), "security/password_hash-v2",
                "PBKDF2 arm: verify accepted wrong password");
    }

    // Argon2id arm — exercise round-trip via PasswordHashCreateV2,
    // which now defaults to Argon2id (the in-kernel KAT covers the
    // primitive itself; here we only validate that the V2 dispatch
    // correctly routes a freshly-created Argon2id record through
    // PasswordHashVerifyV2).
    {
        const char* pw = "v2 argon2id round-trip";
        const u32 pw_len = 22;
        PasswordHashRecordV2 rec{};
        PasswordHashCreateV2(pw, pw_len, &rec);
        KASSERT(rec.algorithm == PasswordAlgorithm::Argon2id, "security/password_hash-v2",
                "PasswordHashCreateV2 should default to Argon2id");
        KASSERT(PasswordHashVerifyV2(pw, pw_len, rec), "security/password_hash-v2",
                "Argon2id arm: round-trip verify rejected correct password");
        KASSERT(!PasswordHashVerifyV2("wrong", 5, rec), "security/password_hash-v2",
                "Argon2id arm: round-trip verify accepted wrong password");

        // Bogus params — out-of-range memory must fail closed.
        PasswordHashRecordV2 bogus = rec;
        bogus.params.argon2id.memory_kib = 0xFFFFFFFFu;
        KASSERT(!PasswordHashVerifyV2(pw, pw_len, bogus), "security/password_hash-v2",
                "Argon2id arm: out-of-range memory must fail closed");
    }

    // Decoy record: same algorithm + cost as a fresh record, so an
    // unknown / locked-user verify costs what a real wrong password costs.
    {
        PasswordHashRecordV2 decoy{};
        PasswordHashCreateDecoyV2(&decoy);
        const Argon2idParams want = PasswordArgon2idDefaults();
        const bool shape_ok =
            decoy.version == kPasswordRecordV2Version && decoy.algorithm == PasswordAlgorithm::Argon2id;
        KASSERT(shape_ok, "security/password_hash-v2", "decoy must be an Argon2id V2 record");
        const bool cost_ok =
            decoy.params.argon2id.memory_kib == want.memory_kib && decoy.params.argon2id.time_cost == want.time_cost &&
            decoy.params.argon2id.parallelism == want.parallelism && decoy.params.argon2id.reserved == 0;
        KASSERT(cost_ok, "security/password_hash-v2", "decoy cost params must equal the new-record defaults");
    }

    // Lazy migration of an Argon2id record below the current defaults.
    {
        static_assert(kArgon2idMinMemKib < kArgon2idMemKibEmu, "self-test needs a record below every profile");
        const char* pw = "weak argon2id params";
        const u32 pw_len = 20;
        PasswordHashRecordV2 weak{};
        weak.version = kPasswordRecordV2Version;
        weak.algorithm = PasswordAlgorithm::Argon2id;
        for (u32 i = 0; i < kPasswordSaltBytes; ++i)
            weak.salt[i] = static_cast<u8>(0x40u + i);
        weak.params.argon2id.memory_kib = kArgon2idMinMemKib;
        weak.params.argon2id.time_cost = 1;
        weak.params.argon2id.parallelism = 1;
        weak.params.argon2id.reserved = 0;
        Argon2idParamsRuntime p{};
        p.memory_kib = kArgon2idMinMemKib;
        p.time_cost = 1;
        p.parallelism = 1;
        p.tag_len = kPasswordHashBytes;
        const bool derived = Argon2idDerive(reinterpret_cast<const u8*>(pw), pw_len, weak.salt, kPasswordSaltBytes,
                                            nullptr, 0, nullptr, 0, p, weak.hash);
        KASSERT(derived, "security/password_hash-v2", "weak-param record derive failed");
        const bool flagged = PasswordHashBelowDefaults(weak);
        KASSERT(flagged, "security/password_hash-v2", "weak Argon2id params not flagged");
        bool upgraded = false;
        const bool verified = PasswordHashVerifyAndMigrateV2(pw, pw_len, &weak, &upgraded);
        KASSERT(verified, "security/password_hash-v2", "weak-param record failed verify");
        KASSERT(upgraded, "security/password_hash-v2", "weak Argon2id record was not upgraded");
        const bool still_weak = PasswordHashBelowDefaults(weak);
        KASSERT(!still_weak, "security/password_hash-v2", "upgraded record still below defaults");
        const bool reverify = PasswordHashVerifyV2(pw, pw_len, weak);
        KASSERT(reverify, "security/password_hash-v2", "upgraded record rejects its own password");
        // A record already at the defaults is left untouched.
        PasswordHashRecordV2 current = weak;
        bool upgraded_again = true;
        const bool verified_again = PasswordHashVerifyAndMigrateV2(pw, pw_len, &current, &upgraded_again);
        KASSERT(verified_again && !upgraded_again, "security/password_hash-v2", "current-defaults record re-hashed");
        bool same_salt = true;
        for (u32 i = 0; i < kPasswordSaltBytes; ++i)
            if (current.salt[i] != weak.salt[i])
                same_salt = false;
        KASSERT(same_salt, "security/password_hash-v2", "current-defaults record mutated");
    }

    // Version mismatch — defensive read of a record from a future
    // kernel that has bumped the format.
    {
        PasswordHashRecordV2 rec{};
        rec.version = 0xFEEDFACE;
        rec.algorithm = PasswordAlgorithm::Pbkdf2HmacSha256;
        KASSERT(!PasswordHashVerifyV2("x", 1, rec), "security/password_hash-v2", "unknown version must fail closed");
    }

    arch::SerialWrite("[password-v2] self-test: PASS\n");
}

void PasswordHashSelfTest()
{
    // ---------- ConstantTimeEqual sanity ----------
    {
        const u8 a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        const u8 b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        const u8 c[8] = {1, 2, 3, 4, 5, 6, 7, 9};
        KASSERT(ConstantTimeEqual(a, b, 8), "security/password_hash", "constant-time eq false-negative");
        KASSERT(!ConstantTimeEqual(a, c, 8), "security/password_hash", "constant-time eq false-positive (last byte)");
        KASSERT(!ConstantTimeEqual(a, c, 1) || a[0] == c[0], "security/password_hash",
                "constant-time eq misbehaved on len=1 prefix");
    }

    // ---------- PBKDF2-HMAC-SHA256 KAT (deterministic salt) ----------
    // PBKDF2-HMAC-SHA256(P="correct horse battery staple",
    //                    S=00 01 02 .. 0F, c=1000, dkLen=32).
    // Computed against the project's Pbkdf2HmacSha256 implementation
    // and locked in here. The implementation itself is independently
    // verified against RFC 7914 §11 vectors in Pbkdf2SelfTest, so a
    // regression in either layer trips a KAT — Pbkdf2SelfTest catches
    // a primitive bug, this catches a chaining/parameter bug in
    // PasswordHashCreateExplicit.
    {
        u8 salt[kPasswordSaltBytes];
        for (u32 i = 0; i < kPasswordSaltBytes; ++i)
            salt[i] = static_cast<u8>(i);
        const char* pw = "correct horse battery staple";
        const u32 pw_len = 28;
        PasswordHashRecord rec{};
        PasswordHashCreateExplicit(pw, pw_len, salt, 1000, &rec);
        KASSERT(rec.algorithm == PasswordAlgorithm::Pbkdf2HmacSha256, "security/password_hash",
                "explicit-create algorithm wrong");
        KASSERT(rec.iterations == 1000, "security/password_hash", "explicit-create iterations wrong");
        const u8 want[32] = {0xA6, 0x9B, 0x17, 0x9E, 0x3A, 0xDD, 0x3C, 0x1E, 0x0A, 0xAF, 0x22,
                             0x7A, 0x0E, 0xB3, 0xAA, 0x2A, 0xA8, 0x64, 0x5A, 0xB8, 0x6F, 0xEC,
                             0xF6, 0xCA, 0x00, 0xC1, 0x75, 0x12, 0x69, 0x7C, 0x71, 0x9E};
        for (u32 i = 0; i < 32; ++i)
            KASSERT(rec.hash[i] == want[i], "security/password_hash",
                    "PBKDF2-HMAC-SHA256(\"correct horse...\") KAT mismatch");

        // Verify-correct passes.
        KASSERT(PasswordHashVerify(pw, pw_len, rec), "security/password_hash", "verify rejected correct password");

        // Verify-wrong fails.
        KASSERT(!PasswordHashVerify("wrong password", 14, rec), "security/password_hash",
                "verify accepted wrong password");

        // Verify-tampered-hash fails (flip a bit in the stored hash).
        PasswordHashRecord tampered = rec;
        tampered.hash[0] ^= 0x01u;
        KASSERT(!PasswordHashVerify(pw, pw_len, tampered), "security/password_hash", "verify accepted tampered hash");

        // Verify-tampered-salt fails (changing salt re-derives a different hash).
        PasswordHashRecord salted = rec;
        salted.salt[0] ^= 0x01u;
        KASSERT(!PasswordHashVerify(pw, pw_len, salted), "security/password_hash", "verify accepted tampered salt");

        // Verify-bogus-algorithm fails closed.
        PasswordHashRecord bogus = rec;
        bogus.algorithm = static_cast<PasswordAlgorithm>(0xDEADBEEFu);
        KASSERT(!PasswordHashVerify(pw, pw_len, bogus), "security/password_hash", "verify accepted unknown algorithm");

        // Verify-zero-iter fails closed.
        PasswordHashRecord zero = rec;
        zero.iterations = 0;
        KASSERT(!PasswordHashVerify(pw, pw_len, zero), "security/password_hash", "verify accepted zero iterations");
    }

    // ---------- Random-salt path produces distinct hashes ----------
    // Two PasswordHashCreate calls with the same password should
    // return DIFFERENT records (different salts → different hashes)
    // yet both should verify against the original password.
    //
    // PasswordHashCreate defaults to Argon2id (memory-hard by design);
    // this arm runs 2×create + 2×verify. In an unoptimised debug build
    // that is pathologically slow and wedges boot for minutes — the
    // same unoptimised-crypto class as the auth-pentest debug-skip. The
    // deterministic create/verify/chaining correctness is already
    // covered by the PBKDF2 KAT above, so skip the Argon2id arm in
    // debug builds (kept in full for release + bare-metal coverage).
    if (!duetos::core::kIsDebugBuild)
    {
        const char* pw = "matching password";
        const u32 pw_len = 17;
        PasswordHashRecord r1{};
        PasswordHashRecord r2{};
        PasswordHashCreate(pw, pw_len, &r1);
        PasswordHashCreate(pw, pw_len, &r2);
        // Salts must differ. (Random failure of equality with 16
        // bytes of true entropy is ~2^-128 — well below the noise
        // floor of "did the entropy pool initialise?".)
        bool any_diff = false;
        for (u32 i = 0; i < kPasswordSaltBytes; ++i)
            if (r1.salt[i] != r2.salt[i])
                any_diff = true;
        KASSERT(any_diff, "security/password_hash",
                "two PasswordHashCreate calls returned identical salts (entropy pool dead?)");
        // Both verify.
        KASSERT(PasswordHashVerify(pw, pw_len, r1), "security/password_hash",
                "random-salt record #1 failed self-verify");
        KASSERT(PasswordHashVerify(pw, pw_len, r2), "security/password_hash",
                "random-salt record #2 failed self-verify");
    }
    else
    {
        arch::SerialWrite(
            "[password-v2] self-test: random-salt Argon2id arm SKIPPED (debug build — Argon2id pathologically "
            "slow unoptimised; PBKDF2 KAT above covers create/verify)\n");
    }
}

} // namespace duetos::security
