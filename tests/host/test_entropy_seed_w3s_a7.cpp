// test_entropy_seed_w3s_a7.cpp — entropy-readiness contract (triage S12).
//
// Covers kernel/util/random.cpp (RandomIsSeeded, RandomMix credit +
// stuck-at health check) and kernel/security/persistence.cpp (the AEAD
// envelope encoder fails closed while the pool is unseeded, and the boot
// self-test survives an unseeded pool instead of panicking).
//
// The CPU stub reports no RDRAND/RDSEED, so the pool starts on the
// Splitmix-tier SHA-256 DRBG seeded only from TSC — the QEMU `-cpu qemu64`
// / pre-Ivy-Bridge case — and only credited hardware-RNG bytes may seed it.
//
// Build with -DW3S_A7_RED_BASELINE against the pre-fix random.cpp /
// persistence.cpp (no RandomIsSeeded) for the RED proof: the
// "encode refused while unseeded" expectations then fail.
//
// The concurrency leg drives both once-per-boot WARN latches (RandomMix's
// health-check rejection, PersistenceEncode's unseeded refusal) from four
// threads at once: each must fire exactly once, and under the TSan host
// lane neither may be an unsynchronised flag.
//
// Built a second time with -DW3S_A7_HW_TIER (target
// entropy_seed_hw_w3s_a7): CpuHas then reports the host's real
// RDRAND/RDSEED, and the test checks that RandomInit hashes CPU RNG
// output into the DRBG and credits it, so the seeded state does not hinge
// on the CPU tier alone. Exits 77 (ctest SKIP) on a host without RDRAND.

#include "host_test_helper.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "crypto_host_shims.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/persistence.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#if defined(W3S_A7_HW_TIER)
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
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
std::recursive_mutex g_host_lock_mtx;
std::atomic<duetos::u64> g_fake_clock{4242};
std::atomic<int> g_warns{0}; // Log runs on the worker threads of the concurrency leg
#if !defined(W3S_A7_RED_BASELINE) && !defined(W3S_A7_HW_TIER) && !defined(W3S_A7_STUCK_CPU) &&                         \
    !defined(W3S_A7_REPEAT_WORD_CPU)
std::atomic<int> g_flush_handler_calls{0};
std::atomic<bool> g_flush_handler_result{true};
bool TestFlushHandler()
{
    g_flush_handler_calls.fetch_add(1, std::memory_order_relaxed);
    return g_flush_handler_result.load(std::memory_order_relaxed);
}
#endif
} // namespace

#if defined(W3S_A7_STUCK_CPU) || defined(W3S_A7_REPEAT_WORD_CPU)
namespace duetos::core
{
#if defined(W3S_A7_REPEAT_WORD_CPU)
// Simulate a stuck CPU RNG repeating a non-uniform 64-bit word (passes the
// byte-histogram CreditHealthCheck, so only the word-repetition check catches it).
constexpr u64 kHostStubCpuWord = 0x0123456789ABCDEFull;
#else
// Simulate a stuck-at-all-ones CPU RNG reporting CF=1 (known Ryzen 3000 /
// AMD 15h/16h microcode failure mode).
constexpr u64 kHostStubCpuWord = ~u64{0};
#endif
bool HostStubRdrandStep(u64* out)
{
    *out = kHostStubCpuWord;
    return true;
}
bool HostStubRdseedStep(u64* out)
{
    *out = kHostStubCpuWord;
    return true;
}
} // namespace duetos::core
#endif

namespace duetos::arch
{
#if defined(W3S_A7_HW_TIER)
static bool HostCpuid(u32 leaf, u32 out[4])
{
#if defined(_MSC_VER)
    int regs[4] = {};
    __cpuidex(regs, static_cast<int>(leaf), 0);
    for (int i = 0; i < 4; ++i)
        out[i] = static_cast<u32>(regs[i]);
    return true;
#else
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (__get_cpuid_count(leaf, 0, &a, &b, &c, &d) == 0)
        return false;
    out[0] = a;
    out[1] = b;
    out[2] = c;
    out[3] = d;
    return true;
#endif
}
bool CpuHas(CpuFeature f)
{
    u32 r[4] = {};
    if (f == kCpuFeatRdrand)
        return HostCpuid(1, r) && (r[2] & (1u << 30)) != 0; // CPUID.1:ECX.RDRAND[30]
    if (f == kCpuFeatRdseed)
        return HostCpuid(7, r) && (r[1] & (1u << 18)) != 0; // CPUID.7.0:EBX.RDSEED[18]
    return false;
}
#elif defined(W3S_A7_STUCK_CPU) || defined(W3S_A7_REPEAT_WORD_CPU)
bool CpuHas(CpuFeature f)
{
    return f == kCpuFeatRdrand; // CPU advertises RDRAND, which returns a stuck word with CF=1
}
#else
bool CpuHas(CpuFeature)
{
    return false; // no RDRAND / RDSEED: Splitmix-tier DRBG only
}
#endif
u64 HpetReadCounter()
{
    return 0; // RandomInit runs before HpetInit on the real boot path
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
    g_host_lock_mtx.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_lock_mtx.unlock();
}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
void LogWithValue(LogLevel level, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

using duetos::u32;
using duetos::u8;
namespace core = duetos::core;
namespace sec = duetos::security;

namespace
{

constexpr u32 kRecCount = 2;
constexpr u32 kRecSize = 16;
constexpr u32 kEnvBytes = sec::kPersistenceHeaderBytes + kRecCount * kRecSize + sec::kPersistenceMacBytes;

sec::PersistenceParams SmallParams()
{
    sec::PersistenceParams p{};
    p.memory_kib = 32;
    p.time_cost = 1;
    p.parallelism = 1;
    return p;
}

bool TryEncode(u8 (&env)[kEnvBytes], const u8 (&plain)[kRecCount * kRecSize])
{
    u32 written = 0;
    const char* pw = "seal-password";
    const bool ok = sec::PersistenceEncode(plain, kRecCount, kRecSize, pw, static_cast<u32>(std::strlen(pw)),
                                           SmallParams(), env, kEnvBytes, &written);
    return ok && written == kEnvBytes;
}

} // namespace

#if defined(W3S_A7_HW_TIER)
int main()
{
    if (!duetos::arch::CpuHas(duetos::arch::kCpuFeatRdrand))
    {
        std::printf("SKIP: entropy_seed_hw_w3s_a7 (host CPU has no RDRAND)\n");
        return 77;
    }
    u8 plain[kRecCount * kRecSize];
    for (u32 i = 0; i < sizeof(plain); ++i)
        plain[i] = static_cast<u8>(0x30 + i);
    u8 env[kEnvBytes];

    core::RandomInit();
    EXPECT_NE(static_cast<u32>(core::RandomCurrentTier()), static_cast<u32>(core::EntropyTier::Splitmix));
    // Seeded because >= 32 CPU-RNG bytes were hashed into the DRBG, not
    // because of the tier: init drew one probe plus four seed words.
    EXPECT_TRUE(core::RandomIsSeeded());
    const core::RandomStats st = core::RandomStatsRead();
    EXPECT_TRUE(st.rdseed_successes + st.rdrand_successes >= 1 + core::kRandomSeedCreditBytes / 8);
    EXPECT_TRUE(TryEncode(env, plain));
    // Seeded from boot: no seal was ever refused, so nothing to re-seal.
    EXPECT_FALSE(sec::PersistenceTakeDeferredSeal());
    return duetos_host_test::finish_main("entropy_seed_hw_w3s_a7");
}
#elif defined(W3S_A7_STUCK_CPU) || defined(W3S_A7_REPEAT_WORD_CPU)
int main()
{
    u8 plain[kRecCount * kRecSize];
    for (u32 i = 0; i < sizeof(plain); ++i)
        plain[i] = static_cast<u8>(0x40 + i);
    u8 env[kEnvBytes];
    u8 env2[kEnvBytes];

    const int warns_before = g_warns.load();
    core::RandomInit();

    // Stuck-at-constant CPU RNG (CF=1, either all-ones or repeated
    // 0x0123456789ABCDEF): must fail the boot health/repetition check, earn
    // zero credit, demote off raw RDRAND, WARN, leave RandomIsSeeded() false,
    // and make PersistenceEncode refuse.
    EXPECT_FALSE(core::RandomIsSeeded());
    EXPECT_EQ(static_cast<u32>(core::RandomCurrentTier()), static_cast<u32>(core::EntropyTier::Splitmix));
    EXPECT_TRUE(g_warns.load() > warns_before);
    EXPECT_FALSE(TryEncode(env, plain));

    // Once 32 healthy hardware-RNG bytes arrive via RandomMix (TPM / virtio-rng),
    // the pool becomes seeded, deferred seal is owed, and two seals carry
    // distinct salt + nonce (drawn from the DRBG, never from the stuck RDRAND).
    u8 hw[32];
    for (u32 i = 0; i < sizeof(hw); ++i)
        hw[i] = static_cast<u8>(0x23 + 11 * i);
    core::RandomMix(hw, sizeof(hw));
    EXPECT_TRUE(core::RandomIsSeeded());
    EXPECT_TRUE(sec::PersistenceTakeDeferredSeal());
    EXPECT_FALSE(sec::PersistenceTakeDeferredSeal());
    EXPECT_TRUE(TryEncode(env, plain));
    EXPECT_TRUE(TryEncode(env2, plain));
    EXPECT_NE(std::memcmp(env + 16, env2 + 16, sec::kPersistenceSaltBytes), 0);
    EXPECT_NE(std::memcmp(env + 48, env2 + 48, sec::kPersistenceNonceBytes), 0);
#if defined(W3S_A7_REPEAT_WORD_CPU)
    return duetos_host_test::finish_main("entropy_seed_repeat_word_cpu_w3s_a7");
#else
    return duetos_host_test::finish_main("entropy_seed_stuck_cpu_w3s_a7");
#endif
}
#else
int main()
{
    u8 plain[kRecCount * kRecSize];
    for (u32 i = 0; i < sizeof(plain); ++i)
        plain[i] = static_cast<u8>(0x30 + i);
    u8 env[kEnvBytes];

    core::RandomInit();
    EXPECT_EQ(static_cast<u32>(core::RandomCurrentTier()), static_cast<u32>(core::EntropyTier::Splitmix));
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(core::RandomIsSeeded());
#endif

    // Arm the deferred-seal marker from the seal-boot side first: this must
    // NOT suppress PersistenceEncode's own once-per-boot refusal WARN below
    // (separate g_warned_unseeded latch).
#ifndef W3S_A7_RED_BASELINE
    sec::PersistenceArmDeferredSeal();
#endif

    // 0. First refusal and first health-check rejection, four threads at
    //    once: each once-per-boot latch logs exactly one WARN.
    //    The barrier keeps every thread's RandomMix (and its latch access)
    //    ahead of every thread's next g_rng_lock acquisition, so a latch
    //    touched outside the lock has no happens-before edge for TSan to
    //    hide behind.
    const int warns_before = g_warns.load();
    std::atomic<int> refused{0};
    std::atomic<int> mixed{0};
    {
        constexpr int kWorkers = 4;
        std::vector<std::thread> workers;
        for (int t = 0; t < kWorkers; ++t)
        {
            workers.emplace_back(
                [&refused, &mixed, &plain, t]()
                {
                    u8 stuck[16] = {};
                    stuck[0] = static_cast<u8>(0xE0 + t); // 15 zeros: fails the health check
                    core::RandomMix(stuck, sizeof(stuck));
                    mixed.fetch_add(1);
                    while (mixed.load() < kWorkers)
                        std::this_thread::yield();
                    u8 env_t[kEnvBytes];
                    if (!TryEncode(env_t, plain))
                        refused.fetch_add(1);
                });
        }
        for (auto& w : workers)
            w.join();
    }
    EXPECT_EQ(refused.load(), 4);
    EXPECT_EQ(g_warns.load() - warns_before, 2); // refusal + rejection, once each, not silent
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(core::RandomIsSeeded());
#endif

    // 1. TSC-only seed: the envelope encoder must refuse (salt + nonce
    //    would be modelable; a repeat reuses the ChaCha20 keystream). The
    //    WARN already fired in leg 0; repeats are DEBUG.
    const int warns_before_repeat = g_warns.load();
    EXPECT_FALSE(TryEncode(env, plain));
    EXPECT_EQ(g_warns.load(), warns_before_repeat);
#ifndef W3S_A7_RED_BASELINE
    // A seal was dropped, but the pool is still unseeded: nothing to
    // re-seal yet, and the pending state is kept for later.
    EXPECT_FALSE(sec::PersistenceTakeDeferredSeal());
    // A flush while unseeded with a registered handler must not fire it.
    g_flush_handler_calls.store(0, std::memory_order_relaxed);
    sec::PersistenceSetDeferredSealHandler(&TestFlushHandler);
    EXPECT_FALSE(sec::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_flush_handler_calls.load(std::memory_order_relaxed), 0);
    sec::PersistenceSetDeferredSealHandler(nullptr);
#endif

    // 2. The boot self-test must survive an unseeded pool (old code would
    //    KASSERT-panic here once the gate exists; with the gate it checks
    //    the refusal and round-trips a fixed test vector instead).
    g_crypto_serial.clear();
    sec::PersistenceSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[persistence] self-test: PASS") != std::string::npos);

    // 3. A stuck-at hardware RNG (all zeros) is mixed but never credited;
    //    its rejection WARN already fired once this boot (leg 0).
    u8 zeros[64] = {};
#ifndef W3S_A7_RED_BASELINE
    const int warns_before_stuck = g_warns.load();
#endif
    core::RandomMix(zeros, sizeof(zeros));
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(core::RandomIsSeeded());
    EXPECT_EQ(g_warns.load(), warns_before_stuck);
#endif
    EXPECT_FALSE(TryEncode(env, plain));

    // 3b. A virtio-rng that writes one byte into its zeroed buffer but
    //     reports all 64 is not credited 64 (one non-zero byte only).
    u8 mostly_zero[64] = {};
    mostly_zero[0] = 0x5C;
    core::RandomMix(mostly_zero, sizeof(mostly_zero));
    // ...nor is a buffer that repeats a short pattern.
    u8 pattern[64];
    for (u32 i = 0; i < sizeof(pattern); ++i)
        pattern[i] = static_cast<u8>(0x10 + (i % 3));
    core::RandomMix(pattern, sizeof(pattern));
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(core::RandomIsSeeded());
#endif
    EXPECT_FALSE(TryEncode(env, plain));

    // 4. A single byte and a short buffer stay below the 32-byte credit.
    const u8 one = 0x9D;
    core::RandomMix(&one, 1);
    u8 hw_a[16];
    for (u32 i = 0; i < sizeof(hw_a); ++i)
        hw_a[i] = static_cast<u8>(0xA1 + 7 * i);
    core::RandomMix(hw_a, sizeof(hw_a));
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(core::RandomIsSeeded());
#endif
    EXPECT_FALSE(TryEncode(env, plain));

    // 5. The second 16 credited bytes reach kRandomSeedCreditBytes.
    u8 hw_b[16];
    for (u32 i = 0; i < sizeof(hw_b); ++i)
        hw_b[i] = static_cast<u8>(0x17 + 13 * i);
    core::RandomMix(hw_b, sizeof(hw_b));
#ifndef W3S_A7_RED_BASELINE
    EXPECT_TRUE(core::RandomIsSeeded());
    // Flushing with no handler registered must not consume the pending marker.
    EXPECT_FALSE(sec::PersistenceFlushDeferredSeals());
    // If the handler reports failure (e.g. AuthSyncPersisted or RbacSyncPersisted
    // failed), Flush must re-arm the marker, log a WARN, and return false so a
    // subsequent flush retries.
    g_flush_handler_calls.store(0, std::memory_order_relaxed);
    g_flush_handler_result.store(false, std::memory_order_relaxed);
    sec::PersistenceSetDeferredSealHandler(&TestFlushHandler);
    const int warns_before_fail_flush = g_warns.load();
    EXPECT_FALSE(sec::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_flush_handler_calls.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(g_warns.load(), warns_before_fail_flush + 1);
    // Retry with succeeding handler: claims and clears the re-armed marker.
    g_flush_handler_result.store(true, std::memory_order_relaxed);
    EXPECT_TRUE(sec::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_flush_handler_calls.load(std::memory_order_relaxed), 2);
    EXPECT_FALSE(sec::PersistenceFlushDeferredSeals());
    EXPECT_EQ(g_flush_handler_calls.load(std::memory_order_relaxed), 2);
    EXPECT_FALSE(sec::PersistenceTakeDeferredSeal());
    sec::PersistenceSetDeferredSealHandler(nullptr);
#endif

    // 6. Seeded: encode succeeds, decodes back, and two seals under one
    //    password carry distinct salt + nonce.
    EXPECT_TRUE(TryEncode(env, plain));
    u8 env2[kEnvBytes];
    EXPECT_TRUE(TryEncode(env2, plain));
    EXPECT_NE(std::memcmp(env + 16, env2 + 16, sec::kPersistenceSaltBytes), 0);
    EXPECT_NE(std::memcmp(env + 48, env2 + 48, sec::kPersistenceNonceBytes), 0);
    u8 back[sizeof(plain)];
    u32 got_count = 0;
    u32 got_size = 0;
    const char* pw = "seal-password";
    EXPECT_TRUE(sec::PersistenceDecode(env, kEnvBytes, pw, static_cast<u32>(std::strlen(pw)), back, sizeof(back),
                                       &got_count, &got_size));
    EXPECT_EQ(got_count, kRecCount);
    EXPECT_EQ(got_size, kRecSize);
    EXPECT_EQ(std::memcmp(back, plain, sizeof(plain)), 0);

    // 7. Seeded self-test leg; seeded encodes never re-arm the re-seal.
    g_crypto_serial.clear();
    sec::PersistenceSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[persistence] self-test: PASS") != std::string::npos);
#ifndef W3S_A7_RED_BASELINE
    EXPECT_FALSE(sec::PersistenceTakeDeferredSeal());
#endif

    return duetos_host_test::finish_main("entropy_seed_w3s_a7");
}
#endif
