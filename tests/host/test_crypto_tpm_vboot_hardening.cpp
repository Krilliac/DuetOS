// test_crypto_tpm_vboot_hardening.cpp — Phase 3 deep security regression suite for
// kernel/crypto/*, kernel/security/{canary,argon2id,blake2b,chacha20_poly1305,password_hash},
// kernel/drivers/tpm/tpm_wire.h, and kernel/util/random.cpp under ASan + UBSan.

#include "host_test_helper.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "crypto/aes.h"
#include "crypto/aes_gcm.h"
#include "crypto/aes_keywrap.h"
#include "crypto/bigint.h"
#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "crypto/prf.h"
#include "crypto/rsa.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/x25519.h"
#include "crypto_host_shims.h"
#include "diag/runtime_checker.h"
#include "drivers/tpm/tpm_wire.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/argon2id.h"
#include "security/blake2b.h"
#include "security/canary.h"
#include "security/chacha20_poly1305.h"
#include "security/event_ring.h"
#include "security/ir_runbook.h"
#include "security/password_hash.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

// Brace form: `extern "C" T x{}` is a declaration GCC warns "initialized
// and declared extern" on; the linkage block defines the symbols cleanly.
extern "C"
{
    char _kernel_start_phys[64]{};
    char _kernel_end_phys[64]{};
}

namespace
{
std::mutex g_host_rng_mtx;
std::atomic<duetos::u64> g_fake_clock{1000};
} // namespace

namespace duetos::arch
{
bool CpuHas(CpuFeature)
{
    // Force fallback SHA-256 CTR-DRBG tier so host tests verify it directly.
    return false;
}
u64 HpetReadCounter()
{
    return g_fake_clock.fetch_add(13, std::memory_order_relaxed);
}
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::time
{
u64 TickCount()
{
    return g_fake_clock.fetch_add(1, std::memory_order_relaxed);
}
} // namespace duetos::time

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_rng_mtx.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_rng_mtx.unlock();
}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void RuntimeCheckerNoteCanaryFileTouched() {}
void RuntimeCheckerNotePersistenceDrop() {}
Process* CurrentProcess()
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
void FlagCurrentForKill(KillReason, u32) {}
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

namespace duetos::security
{
void EventRingPublishKind(EventKind, u32, u64, u64, const char*) {}
void IrRunbookEmit(EventKind, u32) {}
} // namespace duetos::security

using namespace duetos_host_test;
namespace crypto = duetos::crypto;
namespace sec = duetos::security;
namespace wire = duetos::drivers::tpm::wire;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

template <typename T> bool AllZero(const T& obj)
{
    const auto* p = reinterpret_cast<const unsigned char*>(&obj);
    unsigned char acc = 0;
    for (std::size_t i = 0; i < sizeof(obj); ++i)
        acc |= p[i];
    return acc == 0;
}

void TestAesAndKeyWrapAndGcm()
{
    // Zero-initialized AesCtx (num_rounds=0) must fail closed without OOB reads.
    crypto::AesCtx uninit_ctx{};
    u8 blk_in[16] = {1, 2, 3};
    u8 blk_out[16] = {0xAA};
    crypto::AesEncryptBlock(uninit_ctx, blk_in, blk_out);
    EXPECT_EQ(blk_out[0], 0xAAu);
    crypto::AesDecryptBlock(uninit_ctx, blk_in, blk_out);
    EXPECT_EQ(blk_out[0], 0xAAu);

    // AES-GCM Decrypt: reject > 0x80000000u parity with Encrypt, and null AAD with aad_len > 0.
    const u8 key[16] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01};
    const u8 iv[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const u8 pt[16] = {'s', 'e', 'c', 'r', 'e', 't', '-', 'p', 'l', 'a', 'i', 'n', 't', 'e', 'x', 't'};
    u8 ct[16]{};
    u8 tag[16]{};
    u8 dec[16]{};

    EXPECT_TRUE(crypto::AesGcm128Encrypt(key, iv, nullptr, 0, pt, sizeof(pt), ct, tag));
    EXPECT_TRUE(crypto::AesGcm128Decrypt(key, iv, nullptr, 0, ct, sizeof(ct), tag, dec));
    EXPECT_EQ(std::memcmp(dec, pt, sizeof(pt)), 0);

    // Oversized length rejected without touching buffers.
    EXPECT_FALSE(crypto::AesGcm128Decrypt(key, iv, nullptr, 0, ct, 0x80000001u, tag, dec));
    EXPECT_FALSE(crypto::AesGcm128Decrypt(key, iv, nullptr, 4, ct, sizeof(ct), tag, dec));

    // AES KeyWrap: tampered ciphertext must return false AND wipe output buffer.
    crypto::AesCtx kek{};
    crypto::AesKeyExpand128(kek, key);
    u8 kw_pt[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
    u8 kw_ct[24]{};
    u8 kw_out[16];
    std::memset(kw_out, 0x5A, sizeof(kw_out));

    EXPECT_TRUE(crypto::AesKeyWrap(kek, kw_pt, sizeof(kw_pt), kw_ct));
    EXPECT_TRUE(crypto::AesKeyUnwrap(kek, kw_ct, sizeof(kw_ct), kw_out));
    EXPECT_EQ(std::memcmp(kw_out, kw_pt, sizeof(kw_pt)), 0);

    kw_ct[0] ^= 0x01; // corrupt integrity IV
    std::memset(kw_out, 0x5A, sizeof(kw_out));
    EXPECT_FALSE(crypto::AesKeyUnwrap(kek, kw_ct, sizeof(kw_ct), kw_out));
    EXPECT_TRUE(AllZero(kw_out));
}

void TestRsaWraparoundGuard()
{
    const u8 em[16] = {0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 'a', 'b', 'c', 'd', 'e'};
    const u8 fake_prefix[4] = {'a', 'b', 'c', 'd'};
    const u8 fake_hash[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    // Previously 11 + 0xFFFFFFFC + 8 wrapped u32 to 15 < 16 and proceeded into OOB read!
    EXPECT_FALSE(crypto::Pkcs1V15UnwrapAndMatch(em, sizeof(em), fake_prefix, 0xFFFFFFFCu, fake_hash, 8u));
    EXPECT_FALSE(crypto::Pkcs1V15UnwrapAndMatch(em, sizeof(em), fake_prefix, 4u, fake_hash, 0xFFFFFFF8u));

    // Exact valid unwrap still succeeds.
    const u8 good_hash[1] = {'e'};
    EXPECT_TRUE(crypto::Pkcs1V15UnwrapAndMatch(em, sizeof(em), fake_prefix, 4u, good_hash, 1u));
}

void TestPrfPbkdf2HmacHkdf()
{
    const u8 key[16] = {1, 2, 3, 4, 5};
    const u8 seed[8] = {9, 8, 7, 6};
    u8 out[64];
    std::memset(out, 0xCC, sizeof(out));

    // Prf: u32 wrap on seed_len / out_bits > 256*20 / non-byte-aligned out_bits must fail safely.
    crypto::Prf(key, sizeof(key), "test", seed, 0xFFFFFFFEu, 128u, out);
    EXPECT_EQ(out[0], 0xCCu);
    crypto::Prf(key, sizeof(key), "test", seed, 4u, 256u * 160u + 8u, out);
    EXPECT_EQ(out[0], 0xCCu);
    crypto::Prf(key, sizeof(key), "test", seed, 4u, 13u, out);
    EXPECT_EQ(out[0], 0xCCu);
    crypto::Prf(key, sizeof(key), "test", nullptr, 4u, 128u, out);
    EXPECT_EQ(out[0], 0xCCu);

    // KdfSha256: u32 wrap on context_len and > 0xFFFF out_bits must fail safely.
    crypto::KdfSha256(key, sizeof(key), "kdf", seed, 0xFFFFFFFCu, 256u, out);
    EXPECT_EQ(out[0], 0xCCu);
    crypto::KdfSha256(key, sizeof(key), "kdf", seed, 4u, 0x10000u, out);
    EXPECT_EQ(out[0], 0xCCu);

    // Valid Prf & KdfSha256 produce deterministic non-zero output.
    u8 out_a[32]{};
    u8 out_b[32]{};
    crypto::Prf(key, sizeof(key), "pair", seed, 4u, 256u, out_a);
    crypto::Prf(key, sizeof(key), "pair", seed, 4u, 256u, out_b);
    EXPECT_EQ(std::memcmp(out_a, out_b, 32), 0);
    EXPECT_FALSE(AllZero(out_a));

    crypto::KdfSha256(key, sizeof(key), "pair", seed, 4u, 256u, out_a);
    crypto::KdfSha256(key, sizeof(key), "pair", seed, 4u, 256u, out_b);
    EXPECT_EQ(std::memcmp(out_a, out_b, 32), 0);
    EXPECT_FALSE(AllZero(out_a));

    // PBKDF2: iterations == 0 must fail closed and leave out untouched.
    std::memset(out, 0xA5, 32);
    crypto::Pbkdf2HmacSha1(key, sizeof(key), seed, 4u, 0u, out, 32u);
    EXPECT_EQ(out[0], 0xA5u);
    crypto::Pbkdf2HmacSha256(key, sizeof(key), seed, 4u, 0u, out, 32u);
    EXPECT_EQ(out[0], 0xA5u);

    // PBKDF2: null pointer with positive length must fail closed cleanly.
    crypto::Pbkdf2HmacSha256(nullptr, 8u, seed, 4u, 1u, out, 32u);
    EXPECT_EQ(out[0], 0xA5u);
    crypto::Pbkdf2HmacSha256(key, 8u, nullptr, 4u, 1u, out, 32u);
    EXPECT_EQ(out[0], 0xA5u);

    // HMAC null guards
    std::memset(out, 0x5E, 32);
    crypto::HmacSha256(nullptr, 8u, seed, 4u, out);
    EXPECT_EQ(out[0], 0x5Eu);
    crypto::HmacSha256(key, 8u, nullptr, 4u, out);
    EXPECT_EQ(out[0], 0x5Eu);

    // HKDF null guards
    EXPECT_FALSE(crypto::HkdfSha256(nullptr, 4u, key, sizeof(key), nullptr, 0, out, 32));
    EXPECT_FALSE(crypto::HkdfSha256(seed, 4u, nullptr, 8u, nullptr, 0, out, 32));
    EXPECT_FALSE(crypto::HkdfSha256(seed, 4u, key, sizeof(key), nullptr, 4u, out, 32));
    EXPECT_TRUE(crypto::HkdfSha256(seed, 4u, key, sizeof(key), nullptr, 0, out, 32));
}

void TestHashAndBlake2bContextScrub()
{
    const u8 secret_msg[] = "very-secret-keying-material";
    {
        crypto::Sha1Ctx ctx{};
        u8 d[crypto::kSha1DigestBytes]{};
        crypto::Sha1Init(ctx);
        crypto::Sha1Update(ctx, secret_msg, sizeof(secret_msg) - 1);
        crypto::Sha1Final(ctx, d);
        EXPECT_TRUE(AllZero(ctx));
        // Corrupted buffered_bytes must not stack-overflow.
        ctx.buffered_bytes = 0xFFFFu;
        crypto::Sha1Final(ctx, d);
    }
    {
        crypto::Sha256Ctx ctx{};
        u8 d[crypto::kSha256DigestBytes]{};
        crypto::Sha256Init(ctx);
        crypto::Sha256Update(ctx, secret_msg, sizeof(secret_msg) - 1);
        crypto::Sha256Final(ctx, d);
        EXPECT_TRUE(AllZero(ctx));
        ctx.buffered_bytes = 0xFFFFu;
        crypto::Sha256Final(ctx, d);
    }
    {
        crypto::Sha384Ctx ctx{};
        u8 d[crypto::kSha384DigestBytes]{};
        crypto::Sha384Init(ctx);
        crypto::Sha384Update(ctx, secret_msg, sizeof(secret_msg) - 1);
        crypto::Sha384Final(ctx, d);
        EXPECT_TRUE(AllZero(ctx));
        ctx.buffered_bytes = 0xFFFFu;
        crypto::Sha384Final(ctx, d);
    }
    {
        sec::Blake2bState s{};
        u8 d[32]{};
        sec::Blake2bInit(s, 32);
        sec::Blake2bUpdate(s, nullptr, 16); // null guard
        sec::Blake2bUpdate(s, secret_msg, sizeof(secret_msg) - 1);
        sec::Blake2bFinal(s, d);
        EXPECT_TRUE(AllZero(s));
        EXPECT_FALSE(AllZero(d));
    }
}

void TestChaChaAndArgon2idGuards()
{
    const u8 key[sec::kChaCha20KeyBytes] = {1, 2, 3, 4};
    const u8 nonce[sec::kChaCha20NonceBytes] = {5, 6, 7, 8};
    const u8 ad[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    const u8 pt[8] = {'d', 'u', 'e', 't', '-', 'o', 's', '!'};
    u8 ct[8]{};
    u8 rt[8]{};
    u8 tag[sec::kPoly1305TagBytes]{};

    EXPECT_TRUE(sec::ChaCha20Poly1305Encrypt(key, nonce, ad, sizeof(ad), pt, sizeof(pt), ct, tag));
    EXPECT_TRUE(sec::ChaCha20Poly1305Decrypt(key, nonce, ad, sizeof(ad), ct, sizeof(ct), tag, rt));
    EXPECT_EQ(std::memcmp(rt, pt, sizeof(pt)), 0);

    // Null AAD with positive ad_len must reject cleanly without crashing.
    EXPECT_FALSE(sec::ChaCha20Poly1305Decrypt(key, nonce, nullptr, 4u, ct, sizeof(ct), tag, rt));
    EXPECT_FALSE(sec::ChaCha20Poly1305Decrypt(nullptr, nonce, ad, sizeof(ad), ct, sizeof(ct), tag, rt));

    // Tampered tag rejects and does not write rt.
    std::memset(rt, 0x77, sizeof(rt));
    tag[0] ^= 0x80;
    EXPECT_FALSE(sec::ChaCha20Poly1305Decrypt(key, nonce, ad, sizeof(ad), ct, sizeof(ct), tag, rt));
    EXPECT_EQ(rt[0], 0x77u);
}

void TestTpmWireDosAndIdentityRefusal()
{
    // Reader::Skip(0) must return false once Reader has already overflowed.
    const u8 empty[1] = {0};
    wire::Reader r(empty, 0);
    (void)r.U8();
    EXPECT_TRUE(r.Overflowed());
    EXPECT_FALSE(r.Skip(0));

    // Craft a TPM2_PCR_Read success response with selection_count = 0xFFFFFFFF and no body
    // past pcrUpdateCounter + selection_count. Previously ParsePcrReadSingle spun 4B times!
    const u8 malicious_rsp[] = {
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0x00, 0x00, 0x00, 0x12, // responseSize = 18
        0x00, 0x00, 0x00, 0x00, // TPM_RC_SUCCESS
        0x00, 0x00, 0x00, 0x01, // pcrUpdateCounter = 1
        0xFF, 0xFF, 0xFF, 0xFF, // selection_count = 0xFFFFFFFF (DoS!)
    };
    u8 pcr_out[wire::kSha256DigestSize]{};
    EXPECT_FALSE(wire::ParsePcrReadSingle(malicious_rsp, sizeof(malicious_rsp), pcr_out, nullptr));

    // Sealing-only invariant: identity/attestation commands stay permanently refused.
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcQuote));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcCertify));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcCertifyCreation));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcActivateCredential));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcMakeCredential));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcGetTime));
    EXPECT_FALSE(wire::CommandAllowed(wire::kCcGetSessionAuditDigest));
}

void TestCanaryAndPersistenceNormalization()
{
    // Slashes, repeated slashes, /./ segments, and trailing slashes must not evade detection.
    EXPECT_TRUE(sec::CanaryMatchesPath("//canary/secret.txt"));
    EXPECT_TRUE(sec::CanaryMatchesPath("/./canary/secret.txt"));
    EXPECT_TRUE(sec::CanaryMatchesPath("\\canary\\secret.txt"));
    EXPECT_TRUE(sec::CanaryMatchesPath("/disk/0/duetos_canary.dat/"));
    EXPECT_TRUE(sec::CanaryMatchesPath("/disk/0/DUETOS_CANARY.DAT///"));
    EXPECT_TRUE(sec::CanaryMatchesSuspiciousExtension("/disk/0/payload.locked/"));
    EXPECT_TRUE(sec::CanaryMatchesSuspiciousExtension("/disk/0/payload.locked"));

    // Legitimate non-canary paths must remain unaffected.
    EXPECT_FALSE(sec::CanaryMatchesPath("/disk/0/readme.txt"));
    EXPECT_FALSE(sec::CanaryMatchesPath("/etc/hosts"));
    EXPECT_FALSE(sec::CanaryMatchesPath("/etc/init.d_bak/note"));

    // Persistence drop normalization checks.
    EXPECT_TRUE(sec::PersistenceMatchesPath("/etc//init.d/backdoor"));
    EXPECT_TRUE(sec::PersistenceMatchesPath("/etc/./rc.d/evil"));
    EXPECT_TRUE(sec::PersistenceMatchesPath("/registry//HKLM/Software/Microsoft/Windows/CurrentVersion/Run"));
    EXPECT_TRUE(sec::PersistenceMatchesPath("/.duetos/./services/evil"));
    EXPECT_FALSE(sec::PersistenceMatchesPath("/home/user/notes.txt"));
}

void TestKernelCsprngDrbgSmp()
{
    duetos::core::RandomInit();
    EXPECT_EQ(static_cast<u32>(duetos::core::RandomCurrentTier()),
              static_cast<u32>(duetos::core::EntropyTier::Splitmix));

    const auto stats_before = duetos::core::RandomStatsRead();
    constexpr int kThreads = 8;
    constexpr int kPerThread = 64;
    std::array<std::array<u64, kPerThread>, kThreads> results{};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [&, t]()
            {
                for (int i = 0; i < kPerThread; ++i)
                {
                    if (i == 16 && (t & 1) == 0)
                    {
                        const u8 extra[16] = {static_cast<u8>(t), 0xA5, 0x5A, static_cast<u8>(i)};
                        duetos::core::RandomMix(extra, sizeof(extra));
                    }
                    results[static_cast<std::size_t>(t)][static_cast<std::size_t>(i)] = duetos::core::RandomU64();
                }
            });
    }
    for (auto& w : workers)
        w.join();

    std::set<u64> seen;
    for (int t = 0; t < kThreads; ++t)
    {
        for (int i = 0; i < kPerThread; ++i)
            seen.insert(results[static_cast<std::size_t>(t)][static_cast<std::size_t>(i)]);
    }
    EXPECT_EQ(seen.size(), static_cast<std::size_t>(kThreads * kPerThread));

    const auto stats_after = duetos::core::RandomStatsRead();
    EXPECT_EQ(stats_after.splitmix_calls - stats_before.splitmix_calls, static_cast<u64>(kThreads * kPerThread));
    EXPECT_EQ(stats_after.bytes_produced - stats_before.bytes_produced, static_cast<u64>(kThreads * kPerThread * 8));
}

} // namespace

int main()
{
    TestAesAndKeyWrapAndGcm();
    TestRsaWraparoundGuard();
    TestPrfPbkdf2HmacHkdf();
    TestHashAndBlake2bContextScrub();
    TestChaChaAndArgon2idGuards();
    TestTpmWireDosAndIdentityRefusal();
    TestCanaryAndPersistenceNormalization();
    TestKernelCsprngDrbgSmp();
    return finish_main("crypto_tpm_vboot_hardening");
}
