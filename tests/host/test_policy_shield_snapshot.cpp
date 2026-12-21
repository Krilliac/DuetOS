// Hosted concurrency and coherence test for kernel/env/policy_shield.cpp
// (FL-dp-kshell-followups / db:s37:00 secondary / gm:s21:15 / db:s21:06).
//
// Drives concurrent shell writers (PolicyModeSet / ShieldMasterSet) against
// concurrent env-monitor / kselfthink readers (PolicyModeGet / ShieldConfigGet)
// across multiple threads. Before the synchronized single-word atomic snapshot
// fix, TSan flags data races on g_shield_cfg and g_policy_mode AND readers can
// observe torn ShieldConfig masks (e.g. shields_enabled != rule_floor_veto).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "env/policy_shield.h"
#include "log/klog.h"

#include <atomic>
#include <thread>

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void PanicWithValue(const char* mod, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", mod ? mod : "?", msg ? msg : "?");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace
{

using duetos::u32;
using duetos::env::kShieldDefaults;
using duetos::env::PolicyConfigInitFromCmdline;
using duetos::env::PolicyConfigPack;
using duetos::env::PolicyConfigSet;
using duetos::env::PolicyConfigSnapshot;
using duetos::env::PolicyConfigSnapshotGet;
using duetos::env::PolicyConfigUnpack;
using duetos::env::PolicyMode;
using duetos::env::PolicyModeGet;
using duetos::env::PolicyModeName;
using duetos::env::PolicyModeSet;
using duetos::env::PolicyShieldSelfTest;
using duetos::env::ShieldConfig;
using duetos::env::ShieldConfigGet;
using duetos::env::ShieldMasterSet;
using duetos::env::ShieldSetMaster;

bool ShieldIsUniform(const ShieldConfig& c)
{
    const bool m = c.shields_enabled;
    return c.rule_floor_veto == m && c.action_clamp == m && c.circuit_breaker == m && c.explore_cap == m &&
           c.forbidden_actions == m;
}

bool ModeIsValid(PolicyMode m)
{
    return m == PolicyMode::Off || m == PolicyMode::Shadow || m == PolicyMode::Live;
}

void TestSequentialPolicyShieldRuntime()
{
    PolicyConfigInitFromCmdline("autonomic=shadow shields=on");
    EXPECT_TRUE(PolicyModeGet() == PolicyMode::Shadow);
    EXPECT_TRUE(ShieldIsUniform(ShieldConfigGet()));
    EXPECT_TRUE(ShieldConfigGet().shields_enabled);

    PolicyModeSet(PolicyMode::Live);
    EXPECT_TRUE(PolicyModeGet() == PolicyMode::Live);
    EXPECT_TRUE(ShieldConfigGet().shields_enabled);

    ShieldMasterSet(false);
    EXPECT_TRUE(PolicyModeGet() == PolicyMode::Live);
    EXPECT_TRUE(ShieldIsUniform(ShieldConfigGet()));
    EXPECT_FALSE(ShieldConfigGet().shields_enabled);

    ShieldMasterSet(true);
    EXPECT_TRUE(ShieldIsUniform(ShieldConfigGet()));
    EXPECT_TRUE(ShieldConfigGet().shields_enabled);

    PolicyConfigInitFromCmdline("autonomic=off shields=off");
    EXPECT_TRUE(PolicyModeGet() == PolicyMode::Off);
    EXPECT_FALSE(ShieldConfigGet().shields_enabled);
    EXPECT_TRUE(ShieldIsUniform(ShieldConfigGet()));

    // Pack / unpack contract: all 3 modes, invalid-mode fallback to Shadow,
    // and per-flag bit independence.
    {
        ShieldConfig single{};
        single.action_clamp = true;
        single.forbidden_actions = true;
        const PolicyConfigSnapshot s = PolicyConfigUnpack(PolicyConfigPack(PolicyMode::Live, single));
        EXPECT_TRUE(s.mode == PolicyMode::Live);
        EXPECT_FALSE(s.shield.shields_enabled);
        EXPECT_FALSE(s.shield.rule_floor_veto);
        EXPECT_TRUE(s.shield.action_clamp);
        EXPECT_FALSE(s.shield.circuit_breaker);
        EXPECT_FALSE(s.shield.explore_cap);
        EXPECT_TRUE(s.shield.forbidden_actions);

        const PolicyConfigSnapshot bad = PolicyConfigUnpack(0x3u);
        EXPECT_TRUE(bad.mode == PolicyMode::Shadow);
        EXPECT_FALSE(bad.shield.shields_enabled);
    }

    // PolicyConfigSet publishes both mode and shield atomically.
    {
        ShieldConfig raw = kShieldDefaults;
        ShieldSetMaster(raw, false);
        PolicyConfigSet(PolicyMode::Live, raw);
        const PolicyConfigSnapshot snap = PolicyConfigSnapshotGet();
        EXPECT_TRUE(snap.mode == PolicyMode::Live);
        EXPECT_FALSE(snap.shield.shields_enabled);
        EXPECT_TRUE(ShieldIsUniform(snap.shield));
    }

    // Restore safe defaults and run the kernel boot self-test.
    PolicyConfigInitFromCmdline("autonomic=shadow shields=on");
    PolicyShieldSelfTest();
}

void TestAtomicPairedModeAndShieldSnapshot()
{
    ShieldConfig all_off = kShieldDefaults;
    ShieldSetMaster(all_off, false);
    PolicyConfigSet(PolicyMode::Live, kShieldDefaults);

    constexpr u32 kIters = 20000;
    std::atomic<u32> ready{0};
    std::atomic<bool> done{false};
    std::atomic<u32> mismatched_pairs{0};
    std::atomic<u32> reads{0};

    // Writer toggles strictly between (Live, all_on) and (Off, all_off).
    // Because PolicyConfigSnapshotGet() loads one packed word, readers must
    // NEVER observe a cross-field tear such as (Live, all_off) or (Off, all_on).
    std::thread writer(
        [&]()
        {
            ready.fetch_add(1u, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 3u)
                std::this_thread::yield();
            for (u32 i = 0; i < kIters; ++i)
            {
                if ((i & 1u) == 0u)
                    PolicyConfigSet(PolicyMode::Live, kShieldDefaults);
                else
                    PolicyConfigSet(PolicyMode::Off, all_off);
            }
            done.store(true, std::memory_order_release);
        });

    auto reader_fn = [&]()
    {
        ready.fetch_add(1u, std::memory_order_release);
        while (ready.load(std::memory_order_acquire) < 3u)
            std::this_thread::yield();
        u32 local = 0;
        while (!done.load(std::memory_order_acquire) || local < 1000u)
        {
            const PolicyConfigSnapshot snap = PolicyConfigSnapshotGet();
            const bool valid_live =
                (snap.mode == PolicyMode::Live && snap.shield.shields_enabled && ShieldIsUniform(snap.shield));
            const bool valid_off =
                (snap.mode == PolicyMode::Off && !snap.shield.shields_enabled && ShieldIsUniform(snap.shield));
            if (!valid_live && !valid_off)
                mismatched_pairs.fetch_add(1u, std::memory_order_relaxed);
            ++local;
        }
        reads.fetch_add(local, std::memory_order_relaxed);
    };

    std::thread r1(reader_fn);
    std::thread r2(reader_fn);
    writer.join();
    r1.join();
    r2.join();

    EXPECT_TRUE(reads.load() >= 2000u);
    EXPECT_EQ(mismatched_pairs.load(), 0u);
    PolicyConfigInitFromCmdline("autonomic=shadow shields=on");
}

void TestConcurrentShieldAndModeNoTearNoRace()
{
    PolicyConfigInitFromCmdline("autonomic=shadow shields=on");

    constexpr u32 kIters = 20000;
    std::atomic<u32> ready{0};
    std::atomic<bool> done{false};
    std::atomic<u32> torn_shields{0};
    std::atomic<u32> invalid_modes{0};
    std::atomic<u32> reads_total{0};

    std::thread shield_writer(
        [&]()
        {
            ready.fetch_add(1u, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 4u)
                std::this_thread::yield();
            for (u32 i = 0; i < kIters; ++i)
                ShieldMasterSet((i & 1u) != 0u);
        });

    std::thread mode_writer(
        [&]()
        {
            static constexpr PolicyMode kModes[3] = {PolicyMode::Off, PolicyMode::Shadow, PolicyMode::Live};
            ready.fetch_add(1u, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 4u)
                std::this_thread::yield();
            for (u32 i = 0; i < kIters; ++i)
                PolicyModeSet(kModes[i % 3u]);
        });

    auto reader_fn = [&]()
    {
        ready.fetch_add(1u, std::memory_order_release);
        while (ready.load(std::memory_order_acquire) < 4u)
            std::this_thread::yield();
        u32 local_reads = 0;
        while (!done.load(std::memory_order_acquire) || local_reads < 1000u)
        {
            const ShieldConfig cfg = ShieldConfigGet();
            const PolicyMode mode = PolicyModeGet();
            if (!ShieldIsUniform(cfg))
                torn_shields.fetch_add(1u, std::memory_order_relaxed);
            if (!ModeIsValid(mode))
                invalid_modes.fetch_add(1u, std::memory_order_relaxed);
            ++local_reads;
        }
        reads_total.fetch_add(local_reads, std::memory_order_relaxed);
    };

    std::thread reader1(reader_fn);
    std::thread reader2(reader_fn);

    shield_writer.join();
    mode_writer.join();
    done.store(true, std::memory_order_release);
    reader1.join();
    reader2.join();

    EXPECT_TRUE(reads_total.load() >= 2000u);
    EXPECT_EQ(torn_shields.load(), 0u);
    EXPECT_EQ(invalid_modes.load(), 0u);
    PolicyConfigInitFromCmdline("autonomic=shadow shields=on");
}

} // namespace

int main()
{
    TestSequentialPolicyShieldRuntime();
    TestConcurrentShieldAndModeNoTearNoRace();
    TestAtomicPairedModeAndShieldSnapshot();
    return duetos_host_test::finish_main("policy_shield_snapshot");
}
