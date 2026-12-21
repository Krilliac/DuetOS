#include "host_test_helper.h"

#include "net/drsh/drsh.h"
#include "net/drsh/drsh_lockout.h"

#include <mutex>
#include <thread>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace drsh = duetos::net::drsh;
namespace lo = duetos::net::drsh::lockout;
using namespace duetos_host_test;

u32 Ip(u8 a, u8 b, u8 c, u8 d)
{
    const u8 oct[4] = {a, b, c, d};
    return lo::PackIp(oct);
}

void TestPerPeerIsolationAndAutoThaw()
{
    lo::State s{};
    const u64 t0 = 1'000'000'000ULL;
    const u32 attacker = Ip(10, 0, 0, 1);
    const u32 admin = Ip(10, 0, 0, 2);

    for (u32 i = 0; i + 1 < drsh::kDrshLockoutThreshold; ++i)
    {
        const lo::FailureResult fr = lo::RegisterFailure(s, attacker, t0);
        EXPECT_FALSE(fr.peer_locked_now);
        EXPECT_FALSE(fr.global_locked_now);
    }
    const lo::FailureResult lock_fr = lo::RegisterFailure(s, attacker, t0);
    EXPECT_TRUE(lock_fr.peer_locked_now);
    EXPECT_EQ(lock_fr.peer_streak, drsh::kDrshLockoutThreshold);

    bool thawed = false;
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, attacker, t0, &thawed)), static_cast<u32>(lo::Admit::PeerLocked));
    EXPECT_FALSE(thawed);
    EXPECT_EQ(lo::LockedPeerCount(s, t0), 1u);

    // Another peer is still admitted, and its success does not unlock attacker.
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, admin, t0, &thawed)), static_cast<u32>(lo::Admit::Ok));
    lo::Leave(s, admin);
    lo::RegisterSuccess(s, admin, t0);
    EXPECT_EQ(static_cast<u32>(lo::Check(s, attacker, t0, &thawed)), static_cast<u32>(lo::Admit::PeerLocked));

    // Locked until t0 + kDrshLockoutDurationNs, auto-thaws at expiry.
    EXPECT_EQ(static_cast<u32>(lo::Check(s, attacker, t0 + drsh::kDrshLockoutDurationNs - 1u, &thawed)),
              static_cast<u32>(lo::Admit::PeerLocked));
    EXPECT_FALSE(thawed);
    EXPECT_EQ(static_cast<u32>(lo::Check(s, attacker, t0 + drsh::kDrshLockoutDurationNs, &thawed)),
              static_cast<u32>(lo::Admit::Ok));
    EXPECT_TRUE(thawed);
    EXPECT_EQ(lo::LockedPeerCount(s, t0 + drsh::kDrshLockoutDurationNs), 0u);
}

void TestGlobalCapTrustedExemptionAndForgetTrust()
{
    lo::State s{};
    const u64 t0 = 5'000'000'000ULL;
    const u32 admin = Ip(10, 1, 0, 1);
    const u32 stranger = Ip(10, 1, 9, 9);

    lo::RegisterSuccess(s, admin, t0);

    // Spread kDrshGlobalLockoutThreshold failures across distinct peers so no
    // single peer hits the per-peer cap first.
    bool global_armed = false;
    for (u32 i = 0; i < drsh::kDrshGlobalLockoutThreshold; ++i)
    {
        const u32 peer = Ip(10, 2, static_cast<u8>((i / 4u) + 1u), static_cast<u8>(i + 1u));
        const lo::FailureResult fr = lo::RegisterFailure(s, peer, t0 + i);
        if (fr.global_locked_now)
            global_armed = true;
    }
    EXPECT_TRUE(global_armed);

    // Stranger is blocked by global lock; trusted admin is exempt.
    bool thawed = false;
    EXPECT_EQ(static_cast<u32>(lo::Check(s, stranger, t0 + 100u, &thawed)), static_cast<u32>(lo::Admit::GlobalLocked));
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, admin, t0 + 100u, &thawed)), static_cast<u32>(lo::Admit::Ok));
    lo::Leave(s, admin);

    // Admin is still subject to its OWN per-peer lock.
    for (u32 i = 0; i < drsh::kDrshLockoutThreshold; ++i)
        (void)lo::RegisterFailure(s, admin, t0 + 100u);
    EXPECT_EQ(static_cast<u32>(lo::Check(s, admin, t0 + 100u, &thawed)), static_cast<u32>(lo::Admit::PeerLocked));

    // Reset(forget_trust=false) clears locks while keeping trust.
    EXPECT_TRUE(lo::Reset(s, false));
    for (u32 i = 0; i < drsh::kDrshGlobalLockoutThreshold; ++i)
        (void)lo::RegisterFailure(s, Ip(10, 3, static_cast<u8>(i + 1u), 1u), t0 + 200u);
    EXPECT_EQ(static_cast<u32>(lo::Check(s, admin, t0 + 200u, &thawed)), static_cast<u32>(lo::Admit::Ok));

    // Reset(forget_trust=true) drops trust (password rotation).
    EXPECT_TRUE(lo::Reset(s, true));
    for (u32 i = 0; i < drsh::kDrshGlobalLockoutThreshold; ++i)
        (void)lo::RegisterFailure(s, Ip(10, 4, static_cast<u8>(i + 1u), 1u), t0 + 300u);
    EXPECT_EQ(static_cast<u32>(lo::Check(s, admin, t0 + 300u, &thawed)), static_cast<u32>(lo::Admit::GlobalLocked));
}

void TestTableFullEvictionOrderAndHeadroom()
{
    lo::State s{};
    const u64 t0 = 10'000'000'000ULL;

    // Parallel headroom cap for one peer.
    const u32 p0 = Ip(192, 168, 0, 1);
    for (u32 i = 0; i < drsh::kDrshLockoutThreshold; ++i)
        EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, p0, t0, nullptr)), static_cast<u32>(lo::Admit::Ok));
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, p0, t0, nullptr)), static_cast<u32>(lo::Admit::NoHeadroom));
    // Reset keeps in-flight accounting balanced.
    (void)lo::Reset(s, true);
    EXPECT_EQ(s.preauth_in_flight, drsh::kDrshLockoutThreshold);
    for (u32 i = 0; i < drsh::kDrshLockoutThreshold; ++i)
        lo::Leave(s, p0);
    EXPECT_EQ(s.preauth_in_flight, 0u);

    // Fill all slots with locked peers: new peer must get TableFull (fail closed).
    s = lo::State{};
    for (u32 i = 0; i < drsh::kDrshLockoutPeerSlots; ++i)
    {
        const u32 ip = Ip(172, 16, 0, static_cast<u8>(i + 1u));
        for (u32 k = 0; k < drsh::kDrshLockoutThreshold; ++k)
            (void)lo::RegisterFailure(s, ip, t0 + i);
    }
    EXPECT_EQ(lo::LockedPeerCount(s, t0 + 100u), drsh::kDrshLockoutPeerSlots);
    // Global lock also tripped after 16*5 >= 20 failures; thaw global window by
    // resetting only global so TableFull is specifically exercised.
    s.global_locked_until_ns = 0;
    s.global_failures = 0;
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, Ip(172, 16, 1, 99), t0 + 100u, nullptr)),
              static_cast<u32>(lo::Admit::TableFull));

    // Trusted-vs-untrusted eviction: slot 0 is older & trusted, slot 1..15 are
    // newer & untrusted; admitting a 17th peer must evict an untrusted slot and
    // preserve slot 0's trust.
    s = lo::State{};
    const u32 trusted_ip = Ip(10, 9, 0, 1);
    lo::RegisterSuccess(s, trusted_ip, t0);
    for (u32 i = 1; i < drsh::kDrshLockoutPeerSlots; ++i)
    {
        const u32 ip = Ip(10, 9, 0, static_cast<u8>(i + 1u));
        EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, ip, t0 + 10u + i, nullptr)), static_cast<u32>(lo::Admit::Ok));
        lo::Leave(s, ip);
    }
    const u32 newcomer = Ip(10, 9, 1, 1);
    EXPECT_EQ(static_cast<u32>(lo::TryEnter(s, newcomer, t0 + 100u, nullptr)), static_cast<u32>(lo::Admit::Ok));
    lo::Leave(s, newcomer);
    // Confirm trusted_ip stayed trusted when global lock fires.
    s.global_locked_until_ns = t0 + 100u + drsh::kDrshLockoutDurationNs;
    EXPECT_EQ(static_cast<u32>(lo::Check(s, trusted_ip, t0 + 100u, nullptr)), static_cast<u32>(lo::Admit::Ok));
    EXPECT_EQ(static_cast<u32>(lo::Check(s, newcomer, t0 + 100u, nullptr)), static_cast<u32>(lo::Admit::GlobalLocked));
}

void TestConcurrentMutexGuardedStress()
{
    lo::State s{};
    std::mutex mu;
    std::vector<std::thread> threads;
    for (u32 t = 0; t < 4; ++t)
    {
        threads.emplace_back(
            [&, t]()
            {
                const u32 ip = Ip(10, 20, 0, static_cast<u8>(t + 1u));
                for (u32 i = 0; i < 64; ++i)
                {
                    const u64 now = 1'000'000ULL + i * 1'000'000'000ULL;
                    std::lock_guard<std::mutex> lk(mu);
                    if (lo::TryEnter(s, ip, now, nullptr) == lo::Admit::Ok)
                    {
                        if ((i % 3u) == 0u)
                            lo::RegisterSuccess(s, ip, now);
                        else
                            (void)lo::RegisterFailure(s, ip, now);
                        lo::Leave(s, ip);
                    }
                }
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(s.preauth_in_flight, 0u);
}

void TestSaturationAndBackwardsClock()
{
    constexpr u64 kMaxU64 = ~u64{0};
    lo::State s{};
    const u32 peer = Ip(192, 0, 2, 10);
    const u64 near_max = kMaxU64 - 1000ULL;

    for (u32 i = 0; i < drsh::kDrshLockoutThreshold; ++i)
        (void)lo::RegisterFailure(s, peer, near_max);
    EXPECT_EQ(lo::Check(s, peer, kMaxU64 - 1ULL, nullptr), lo::Admit::PeerLocked);

    lo::State sg{};
    for (u32 i = 0; i < drsh::kDrshGlobalLockoutThreshold; ++i)
        (void)lo::RegisterFailure(sg, Ip(198, 51, 100, static_cast<u8>(i + 1u)), near_max);
    EXPECT_EQ(sg.global_locked_until_ns, kMaxU64);
    EXPECT_EQ(lo::Check(sg, Ip(203, 0, 113, 1), kMaxU64 - 1ULL, nullptr), lo::Admit::GlobalLocked);

    // Backwards clock must not clear accumulated global failures.
    lo::State sb{};
    const u64 t_hi = 200'000'000'000ULL;
    const u64 t_lo = 100'000'000'000ULL;
    (void)lo::RegisterFailure(sb, peer, t_hi);
    EXPECT_EQ(sb.global_failures, 1u);
    (void)lo::Check(sb, peer, t_lo, nullptr);
    EXPECT_EQ(sb.global_failures, 1u);
    EXPECT_EQ(sb.global_window_start_ns, t_hi);
}

} // namespace

int main()
{
    TestPerPeerIsolationAndAutoThaw();
    TestGlobalCapTrustedExemptionAndForgetTrust();
    TestTableFullEvictionOrderAndHeadroom();
    TestConcurrentMutexGuardedStress();
    TestSaturationAndBackwardsClock();
    return finish_main("drsh_lockout");
}
