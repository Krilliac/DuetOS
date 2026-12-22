/*
 * DuetOS — TSC-jitter entropy source (health-tested, credited).
 *
 * Closes the random.h gap for CPUs without RDRAND/RDSEED and with no TPM /
 * virtio-rng credit: without it the DRBG never becomes seeded and every
 * sealed store (persistence, auth, rbac, seal_boot) refuses to write.
 *
 * Noise source: the duration of a data-dependent 256-access walk over a
 * 64 KiB buffer (> typical 32 KiB L1D, missing into L2/DRAM) measured with
 * RDTSC. Cache, TLB, DRAM refresh, SMI and interrupt timing vary it run to
 * run. One sample = the TSC delta between consecutive walks.
 *
 * Health tests (NIST SP 800-90B section 4.4) run on every raw delta with
 * assessed min-entropy H = 1/kRandomJitterOsr bit per sample and false-
 * positive rate alpha = 2^-30, over at least 1024 consecutive samples
 * (SP 800-90B section 4.3 start-up length):
 *   - Repetition Count Test: kRandomJitterRctCutoff identical deltas in a row.
 *   - Adaptive Proportion Test: the first delta of a kRandomJitterAptWindow
 *     window recurs kRandomJitterAptCutoff times inside that window.
 * Either failure ends that run with nothing credited.
 * A sample whose delta, 2nd or 3rd derivative is zero is 'stuck': it is
 * hashed but never counted toward the credit.
 *
 * Credit: kRandomJitterRequiredSamples non-stuck samples (osr * (256 + 64)
 * assessed bits) are SHA-256 conditioned into 32 bytes and handed to
 * RandomMix, which credits them like a hardware RNG. Fewer within
 * kRandomJitterMaxSamples -> nothing credited.
 *
 * GAP: H = 1/3 bit/sample is a modelling assumption, not a measured SP 800-90B
 * restart/IID estimate, and a hypervisor can influence virtualized TSC timing;
 * revisit when EFI_RNG_PROTOCOL handoff lands via a direct UEFI loader.
 *
 * Runs: at most kJitterMaxRuns per boot. The first runs before AuthInit, so
 * before the timer and scheduler are up; a refused run is retried once later
 * in the boot with fresh health-test state.
 *
 * Context: kernel, boot task (one run at a time, claimed atomically). Spins
 * for a few milliseconds; not IRQ-safe.
 */

#include "util/random.h"

#include "arch/x86_64/timer.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "util/compiler.h"

#if defined(_MSC_VER)
#include <atomic>
#if defined(_M_X64)
#include <intrin.h>
#endif
#endif

namespace duetos::core
{

#if defined(DUETOS_HOST_TEST) && defined(DUETOS_RANDOM_HOST_JITTER_STUB)
// Host-test seam: scripted timestamps. Never compiled into the kernel.
u64 HostStubJitterTimestamp();
#endif

namespace
{

constexpr u32 kJitterMemBytes = 64u * 1024u; // > typical 32 KiB L1D: misses into L2
constexpr u32 kJitterMemAccesses = 256u;
constexpr u32 kJitterMemStride = 67u;
constexpr u32 kJitterStartupSamples = 1024u; // SP 800-90B 4.3 start-up test length
constexpr u32 kJitterMaxRuns = 2u;           // before AuthInit, then before the deferred seals

// Both written only by the run that holds g_jitter_busy.
volatile u8 g_jitter_mem[kJitterMemBytes];
constinit u32 g_jitter_runs = 0;
constinit u32 g_jitter_busy = 0;

u32 SwapBusy(u32 value)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(g_jitter_busy).exchange(value, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(&g_jitter_busy, value, __ATOMIC_ACQ_REL);
#endif
}

u64 JitterTimestamp()
{
#if defined(DUETOS_HOST_TEST) && defined(DUETOS_RANDOM_HOST_JITTER_STUB)
    return HostStubJitterTimestamp();
#elif defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
    _mm_lfence();
    const u64 tsc = ::duetos::arch::TscRead();
    _mm_lfence();
    return tsc;
#else
    __asm__ volatile("lfence" ::: "memory");
    const u64 tsc = ::duetos::arch::TscRead();
    __asm__ volatile("lfence" ::: "memory");
    return tsc;
#endif
#else
    return ::duetos::arch::TscRead();
#endif
}

// Position advance depends on the previous delta/timestamp seed so consecutive
// walks do not replay one fixed cache-line cycle.
DUETOS_NO_SANITIZE_WRAP u32 MemoryWalk(u32 pos, u64 seed)
{
    for (u32 i = 0; i < kJitterMemAccesses; ++i)
    {
        const u32 hop = kJitterMemStride + static_cast<u32>((seed >> (i & 56u)) & 0x3Fu) * 64u;
        pos = (pos + hop) % kJitterMemBytes;
        g_jitter_mem[pos] = static_cast<u8>(g_jitter_mem[pos] + static_cast<u8>(seed >> (i & 56u)) + 1u);
    }
    return pos;
}

struct JitterDeltas
{
    u64 prev_ts;
    u64 prev_delta;
    u64 prev_delta2;
};

// Unsigned wrap is intended (TSC deltas and their derivatives).
DUETOS_NO_SANITIZE_WRAP u64 NextDelta(JitterDeltas& d, u64 now, bool* stuck)
{
    const u64 delta = now - d.prev_ts;
    const u64 delta2 = delta - d.prev_delta;
    const u64 delta3 = delta2 - d.prev_delta2;
    d.prev_ts = now;
    d.prev_delta = delta;
    d.prev_delta2 = delta2;
    *stuck = (delta == 0 || delta2 == 0 || delta3 == 0);
    return delta;
}

struct JitterHealth
{
    u64 rct_last;
    u32 rct_count;
    u32 apt_observed;
    u64 apt_base;
    u32 apt_count;
};

// SP 800-90B 4.4.1 (RCT) + 4.4.2 (APT). True while the source is healthy.
bool HealthFeed(JitterHealth& h, u64 delta)
{
    if (h.rct_count != 0 && delta == h.rct_last)
    {
        if (++h.rct_count >= kRandomJitterRctCutoff)
            return false;
    }
    else
    {
        h.rct_last = delta;
        h.rct_count = 1;
    }

    if (h.apt_observed == 0)
    {
        h.apt_base = delta;
        h.apt_count = 1;
        h.apt_observed = 1;
        return true;
    }
    if (delta == h.apt_base && ++h.apt_count >= kRandomJitterAptCutoff)
        return false;
    if (++h.apt_observed >= kRandomJitterAptWindow)
        h.apt_observed = 0;
    return true;
}

// One complete collection: fresh conditioner, health tests and counters.
bool CollectJitterRun()
{
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    static constexpr u8 kDomain[8] = {'D', 'U', 'E', 'T', 'J', 'T', 'R', '1'};
    crypto::Sha256Update(ctx, kDomain, sizeof(kDomain));

    JitterHealth health{};
    JitterDeltas deltas{};
    deltas.prev_ts = JitterTimestamp();
    u32 pos = 0;
    u32 taken = 0;
    u32 healthy = 0;
    bool health_ok = true;
    u8 le[8];
    crypto::ScopeWipe wipe_le{le, sizeof(le)};
    while (taken < kRandomJitterMaxSamples && (healthy < kRandomJitterRequiredSamples || taken < kJitterStartupSamples))
    {
        pos = MemoryWalk(pos, deltas.prev_delta ^ deltas.prev_ts);
        bool stuck = false;
        const u64 delta = NextDelta(deltas, JitterTimestamp(), &stuck);
        ++taken;
        for (u32 b = 0; b < 8; ++b)
            le[b] = static_cast<u8>(delta >> (8u * b));
        crypto::Sha256Update(ctx, le, sizeof(le));
        if (!HealthFeed(health, delta))
        {
            health_ok = false;
            break;
        }
        if (!stuck)
            ++healthy;
    }

    u8 digest[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_digest{digest, sizeof(digest)};
    crypto::Sha256Final(ctx, digest);
    crypto::VolatileZero(&ctx, sizeof(ctx));

    if (!health_ok)
    {
        KLOG_WARN("core/random", "TSC jitter failed the SP 800-90B health test; not credited");
        KLOG_DEBUG_V("core/random", "jitter samples before health failure", taken);
        return false;
    }
    if (healthy < kRandomJitterRequiredSamples)
    {
        KLOG_WARN_V("core/random", "TSC jitter: too few non-stuck samples, not credited; non-stuck", healthy);
        return false;
    }

    RandomMix(digest, sizeof(digest));
    const bool seeded = RandomIsSeeded();
    if (seeded)
    {
        KLOG_INFO_V("core/random", "TSC jitter entropy credited; samples", taken);
    }
    return seeded;
}

} // namespace

bool RandomCollectJitter()
{
    if (RandomIsSeeded())
        return false;
    if (SwapBusy(1u) != 0u)
        return false;
    bool seeded = false;
    if (g_jitter_runs < kJitterMaxRuns)
    {
        ++g_jitter_runs;
        seeded = CollectJitterRun();
    }
    (void)SwapBusy(0u);
    return seeded;
}

} // namespace duetos::core
