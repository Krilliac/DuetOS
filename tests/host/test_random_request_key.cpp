// RandomFillBytes: the work under the RNG lock is bounded whatever the length,
// and a CPU generator that sticks after boot never reaches the caller.
//
// Links the shipping random.cpp with the CPU RNG replaced
// (DUETOS_RANDOM_HOST_CPU_STUB).

#include "host_test_helper.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "crypto_host_shims.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"

#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

extern "C"
{
    char _kernel_start_phys[64]{};
    char _kernel_end_phys[64]{};
}

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

std::mutex g_rng_mutex;
std::atomic<u64> g_steps{0};
std::atomic<u64> g_warns{0};
std::atomic<bool> g_stuck{false};
std::atomic<u64> g_word{1};
u64 g_steps_at_lock = 0;     // guarded by g_rng_mutex
u64 g_most_steps_locked = 0; // guarded by g_rng_mutex

bool CpuStep(u64* out)
{
    g_steps.fetch_add(1);
    if (g_stuck.load())
    {
        *out = ~u64{0};
        return true;
    }
    // Distinct, byte-diverse words (SplitMix64).
    u64 z = g_word.fetch_add(1) * 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    *out = z ^ (z >> 31);
    return true;
}

} // namespace

namespace duetos::core
{
bool HostStubRdrandStep(u64* out)
{
    return CpuStep(out);
}
bool HostStubRdseedStep(u64* out)
{
    return CpuStep(out);
}
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.fetch_add(1);
}
void LogWithValue(LogLevel level, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        g_warns.fetch_add(1);
}
} // namespace duetos::core

namespace duetos::arch
{
bool CpuHas(CpuFeature)
{
    return true;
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
    return 0;
}
} // namespace duetos::time

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_rng_mutex.lock();
    g_steps_at_lock = g_steps.load();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    const u64 used = g_steps.load() - g_steps_at_lock;
    if (used > g_most_steps_locked)
        g_most_steps_locked = used;
    g_rng_mutex.unlock();
}
} // namespace duetos::sync

namespace
{

using duetos::core::RandomFillBytes;

void TestFillsExactly()
{
    for (u64 len = 0; len <= 100; ++len)
    {
        std::array<u8, 132> buf;
        // Two passes over different backgrounds: a byte that is never written
        // keeps its background value in both.
        bool written[100] = {};
        for (const u8 background : {u8{0x00}, u8{0x5A}, u8{0xC3}})
        {
            buf.fill(background);
            RandomFillBytes(buf.data() + 16, len);
            for (u64 i = 0; i < 16; ++i)
                EXPECT_EQ(buf[i], background);
            for (u64 i = 16 + len; i < buf.size(); ++i)
                EXPECT_EQ(buf[i], background);
            for (u64 i = 0; i < len; ++i)
                written[i] = written[i] || buf[16 + i] != background;
        }
        for (u64 i = 0; i < len; ++i)
            EXPECT_TRUE(written[i]);
    }
    RandomFillBytes(nullptr, 16);
}

void TestWorkUnderTheLockIsBounded()
{
    std::vector<u8> buf(1u << 20);
    u64 before = g_steps.load();
    RandomFillBytes(buf.data(), 4096);
    EXPECT_TRUE(g_steps.load() - before <= 8);

    // One 64-bit draw stays one CPU draw.
    before = g_steps.load();
    (void)duetos::core::RandomU64();
    EXPECT_EQ(g_steps.load() - before, u64{1});

    g_most_steps_locked = 0;
    RandomFillBytes(buf.data(), buf.size());
    EXPECT_TRUE(g_most_steps_locked <= 8);
}

void TestThreadsNeverShareABlock()
{
    constexpr int kThreads = 8;
    std::array<std::array<u8, 4096>, kThreads> out{};
    std::vector<std::thread> workers;
    for (int t = 0; t < kThreads; ++t)
        workers.emplace_back([&out, t] { RandomFillBytes(out[static_cast<std::size_t>(t)].data(), 4096); });
    for (auto& w : workers)
        w.join();
    std::set<std::array<u8, 32>> seen;
    for (const auto& one : out)
    {
        for (std::size_t off = 0; off < one.size(); off += 32)
        {
            std::array<u8, 32> block;
            std::memcpy(block.data(), one.data() + off, 32);
            seen.insert(block);
        }
    }
    EXPECT_EQ(seen.size(), std::size_t{kThreads * 128});
}

bool AllOnes(const u8* p, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        if (p[i] != 0xFF)
            return false;
    }
    return true;
}

void TestStuckAfterBoot()
{
    // Healthy at boot, so the pool is seeded and the CPU tier is in use.
    EXPECT_TRUE(duetos::core::RandomIsSeeded());
    EXPECT_TRUE(duetos::core::RandomCurrentTier() == duetos::core::EntropyTier::Rdseed);
    const u64 warns = g_warns.load();
    g_stuck.store(true);

    EXPECT_TRUE(duetos::core::RandomU64() != ~u64{0});
    u8 buf[4096];
    RandomFillBytes(buf, sizeof(buf));
    EXPECT_FALSE(AllOnes(buf, sizeof(buf)));
    u8 again[32];
    RandomFillBytes(again, sizeof(again));
    EXPECT_FALSE(AllOnes(again, sizeof(again)));
    EXPECT_TRUE(std::memcmp(buf, again, sizeof(again)) != 0);

    // The source is dropped, once and with one warning; the seeded pool stays.
    EXPECT_TRUE(duetos::core::RandomCurrentTier() == duetos::core::EntropyTier::Splitmix);
    EXPECT_EQ(g_warns.load() - warns, u64{1});
    EXPECT_TRUE(duetos::core::RandomIsSeeded());
    const u64 steps = g_steps.load();
    RandomFillBytes(buf, sizeof(buf));
    EXPECT_EQ(g_steps.load(), steps);
    EXPECT_EQ(g_warns.load() - warns, u64{1});
}

} // namespace

int main()
{
    duetos::core::RandomInit();
    TestFillsExactly();
    TestWorkUnderTheLockIsBounded();
    TestThreadsNeverShareABlock();
    TestStuckAfterBoot();
    return ::duetos_host_test::finish_main("test_random_request_key");
}
