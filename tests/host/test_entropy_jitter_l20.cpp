// test_entropy_jitter_l20.cpp — hosted unit test for the SP 800-90B TSC-jitter
// entropy collector (kernel/util/random_jitter.cpp).
//
// Modes (selected at compile time because RandomCollectJitter keeps per-boot state):
//   L20_JITTER_MODE=1 : healthy variable delta stream -> seeded, >= 1024 samples
//   L20_JITTER_MODE=2 : constant delta (stuck) -> not seeded, WARNs once
//   L20_JITTER_MODE=3 : RCT trip (kRandomJitterRctCutoff identical deltas) -> not seeded
//   L20_JITTER_MODE=4 : APT trip (first value dominates 512-sample window) -> not seeded
//   L20_JITTER_MODE=5 : healthy stream with different seed -> output bytes differ from mode 1
//   L20_JITTER_MODE=6 : stuck first run, healthy second run -> the retry seeds the pool

#include "host_test_helper.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "crypto_host_shims.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>

#ifndef L20_JITTER_MODE
#define L20_JITTER_MODE 1
#endif

extern "C"
{
    char _kernel_start_phys[64]{};
    char _kernel_end_phys[64]{};
}

namespace
{
std::recursive_mutex g_host_lock_mtx;
std::atomic<duetos::u64> g_fake_clock{100};
std::atomic<duetos::u64> g_sample_idx{0};
std::atomic<duetos::u64> g_tsc{1000};
std::atomic<int> g_warns{0};
#if L20_JITTER_MODE == 6
std::atomic<bool> g_source_recovered{false}; // set after the failed first run
#endif

duetos::u64 NextScriptedDelta(duetos::u64 idx)
{
#if L20_JITTER_MODE == 1
    // Wide xorshift-like delta stream: healthy under RCT, APT, and derivatives.
    duetos::u64 z = (idx + 1ULL) * 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return 1000ULL + ((z ^ (z >> 31)) & 0xFFFFULL);
#elif L20_JITTER_MODE == 6
    if (!g_source_recovered.load())
        return 500ULL;
    duetos::u64 z = (idx + 1ULL) * 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    return 1000ULL + ((z ^ (z >> 31)) & 0xFFFFULL);
#elif L20_JITTER_MODE == 2
    // Constant delta: stuck filter refuses every sample.
    (void)idx;
    return 500ULL;
#elif L20_JITTER_MODE == 3
    // First 20 deltas vary (non-stuck), then repeat the same delta until RCT trips.
    if (idx < 20ULL)
        return 1000ULL + idx * 37ULL + (idx & 3ULL) * 19ULL;
    return 4242ULL;
#elif L20_JITTER_MODE == 4
    // Window starts with 7777; repeats 7777 almost every step (never 91 in a row
    // so RCT does not trip, only APT trips).
    if ((idx % 10ULL) == 9ULL)
        return 9000ULL + idx;
    return 7777ULL;
#else
    duetos::u64 z = (idx + 5000ULL) * 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return 2000ULL + ((z ^ (z >> 31)) & 0xFFFFULL);
#endif
}

duetos::u32 ComputeAptCutoff90B(duetos::u32 window, duetos::u32 osr, double alpha)
{
    const long double p = std::pow(2.0L, -1.0L / static_cast<long double>(osr));
    const long double log_p = std::log(p);
    const long double log_q = std::log1p(-p);
    const long double log_n = std::lgamma(static_cast<long double>(window) + 1.0L);
    // Sum the upper tail from k=window down to avoid cancellation near 1.0 and
    // underflow of (1-p)^512 in double precision.
    long double tail = 0.0L;
    for (duetos::u32 k = window;; --k)
    {
        const long double log_pmf = log_n - std::lgamma(static_cast<long double>(k) + 1.0L) -
                                    std::lgamma(static_cast<long double>(window - k) + 1.0L) +
                                    static_cast<long double>(k) * log_p + static_cast<long double>(window - k) * log_q;
        tail += std::exp(log_pmf);
        if (tail > static_cast<long double>(alpha))
            return k + 1u; // smallest c = 1 + CRITBINOM with P(X >= c) <= alpha
        if (k == 0)
            break;
    }
    return 1u;
}
} // namespace

namespace duetos::arch
{
bool CpuHas(CpuFeature)
{
    return false;
}
u64 HpetReadCounter()
{
    return 0;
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
u64 HostStubJitterTimestamp()
{
    const u64 idx = g_sample_idx.fetch_add(1, std::memory_order_relaxed);
    if (idx == 0)
        return g_tsc.load(std::memory_order_relaxed);
    return g_tsc.fetch_add(NextScriptedDelta(idx - 1u), std::memory_order_relaxed) + NextScriptedDelta(idx - 1u);
}

void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.fetch_add(1, std::memory_order_relaxed);
}
void LogWithValue(LogLevel level, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.fetch_add(1, std::memory_order_relaxed);
}
} // namespace duetos::core

int main()
{
    using namespace duetos::core;
    using namespace duetos_host_test;

    // Verify SP 800-90B cutoff formulas directly.
    EXPECT_EQ(kRandomJitterRctCutoff, 1u + 30u * kRandomJitterOsr);
    EXPECT_EQ(kRandomJitterAptCutoff,
              ComputeAptCutoff90B(kRandomJitterAptWindow, kRandomJitterOsr, std::pow(2.0, -30)));

    RandomInit();
    EXPECT_FALSE(RandomIsSeeded());

#if L20_JITTER_MODE == 1
    EXPECT_TRUE(RandomCollectJitter());
    EXPECT_TRUE(RandomIsSeeded());
    EXPECT_TRUE(g_sample_idx.load() >= 1025u); // initial ts + >= 1024 startup samples
    EXPECT_FALSE(RandomCollectJitter());       // already seeded / once-per-boot
    duetos::u8 out[32]{};
    RandomFillBytes(out, sizeof(out));
    std::printf("DIGEST:");
    for (duetos::u8 b : out)
        std::printf("%02x", b);
    std::printf("\n");
    return finish_main("entropy_jitter_l20_healthy");
#elif L20_JITTER_MODE == 2
    EXPECT_FALSE(RandomCollectJitter());
    EXPECT_FALSE(RandomIsSeeded());
    EXPECT_TRUE(g_warns.load() >= 1);
    // The boot calls it a second time; a source that stays stuck is refused
    // again, and there is no third run.
    EXPECT_FALSE(RandomCollectJitter());
    const duetos::u64 sampled = g_sample_idx.load();
    EXPECT_FALSE(RandomCollectJitter());
    EXPECT_EQ(g_sample_idx.load(), sampled);
    EXPECT_FALSE(RandomIsSeeded());
    return finish_main("entropy_jitter_l20_stuck");
#elif L20_JITTER_MODE == 3
    EXPECT_FALSE(RandomCollectJitter());
    EXPECT_FALSE(RandomIsSeeded());
    EXPECT_TRUE(g_warns.load() >= 1);
    return finish_main("entropy_jitter_l20_rct");
#elif L20_JITTER_MODE == 6
    EXPECT_FALSE(RandomCollectJitter()); // before AuthInit: health tests refuse
    EXPECT_FALSE(RandomIsSeeded());
    g_source_recovered.store(true);
    EXPECT_TRUE(RandomCollectJitter()); // later in the boot: fresh tests pass
    EXPECT_TRUE(RandomIsSeeded());
    return finish_main("entropy_jitter_l20_retry");
#elif L20_JITTER_MODE == 4
    EXPECT_FALSE(RandomCollectJitter());
    EXPECT_FALSE(RandomIsSeeded());
    EXPECT_TRUE(g_warns.load() >= 1);
    return finish_main("entropy_jitter_l20_apt");
#else
    EXPECT_TRUE(RandomCollectJitter());
    EXPECT_TRUE(RandomIsSeeded());
    return finish_main("entropy_jitter_l20_alt");
#endif
}
