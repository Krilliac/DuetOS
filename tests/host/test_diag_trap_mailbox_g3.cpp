// SPDX-License-Identifier: MIT
//
// Hosted test for kernel/diag/trap_mailbox.h — the lock-free single-slot
// mailbox that trap / NMI context posts into and task context drains
// (fix journal trap records, fault-react pending faults, the FMA ereport
// ring). Covers the protocol states deterministically (empty, pending,
// overwrite, a poster interrupted mid-write, double take, peek) and then
// stresses one poster thread against two drain threads: every taken value
// must be internally consistent (no torn copy), strictly newer than the
// last one taken (no double take, no resurrection), and the counts must
// add up. Run it under ASan (default lane) and TSan
// (DUETOS_HOST_TESTS_TSAN) — the payload is copied with relaxed atomics,
// so TSan must stay quiet.

#include "host_test_helper.h"

#include "diag/trap_mailbox.h"

#include <atomic>
#include <thread>
#include <vector>

namespace
{
using namespace duetos;
using namespace duetos::diag;

// Five words, all derived from one counter, so a torn copy is visible.
struct Payload
{
    u64 a;
    u64 b;
    u64 c;
    u64 d;
    u64 e;
};

Payload Make(u64 n)
{
    return Payload{n, ~n, n * 3u, n ^ 0x5A5A5A5A5A5A5A5Aull, n + 7u};
}

bool Consistent(const Payload& p)
{
    const Payload want = Make(p.a);
    return p.b == want.b && p.c == want.c && p.d == want.d && p.e == want.e;
}

void TestStates()
{
    TrapMailbox<Payload> mb{};
    Payload out{};
    EXPECT_FALSE(TrapMailboxPending(mb));
    EXPECT_FALSE(TrapMailboxTake(mb, &out));
    EXPECT_FALSE(TrapMailboxPeek(mb, &out));

    EXPECT_TRUE(TrapMailboxPost(mb, Make(1)) == TrapPostResult::Posted);
    EXPECT_TRUE(TrapMailboxPending(mb));
    EXPECT_TRUE(TrapMailboxPeek(mb, &out) && out.a == 1u);
    EXPECT_TRUE(TrapMailboxPending(mb)); // peek does not consume

    // A second post before any drain replaces the first and says so.
    EXPECT_TRUE(TrapMailboxPost(mb, Make(2)) == TrapPostResult::Overwrote);
    EXPECT_TRUE(TrapMailboxTake(mb, &out));
    EXPECT_EQ(out.a, 2u);
    EXPECT_TRUE(Consistent(out));
    EXPECT_FALSE(TrapMailboxPending(mb));
    EXPECT_FALSE(TrapMailboxTake(mb, &out)); // taken exactly once

    // After a take, the next post lands on an empty slot.
    EXPECT_TRUE(TrapMailboxPost(mb, Make(3)) == TrapPostResult::Posted);

    // A poster interrupted mid-write leaves seq odd: a nested post (NMI on
    // top of a trap) is dropped without waiting, and a drain sees nothing.
    const u64 saved = mb.seq;
    mb.seq = saved + 1u;
    EXPECT_TRUE(TrapMailboxPost(mb, Make(4)) == TrapPostResult::Collided);
    EXPECT_FALSE(TrapMailboxPending(mb));
    EXPECT_FALSE(TrapMailboxTake(mb, &out));
    EXPECT_FALSE(TrapMailboxPeek(mb, &out));
    mb.seq = saved; // the interrupted poster "finishes" (value 3 stays)
    EXPECT_TRUE(TrapMailboxTake(mb, &out) && out.a == 3u);

    EXPECT_FALSE(TrapMailboxTake(mb, static_cast<Payload*>(nullptr)));
}

void TestStress()
{
    constexpr u64 kPosts = 200000;
    TrapMailbox<Payload> mb{};
    std::atomic<bool> done{false};
    std::atomic<u64> taken_total{0};
    std::atomic<u64> torn{0};
    std::atomic<u64> stale{0};
    std::atomic<u64> doubled{0};
    std::vector<std::atomic<u8>> seen(kPosts + 1);
    u64 replaced = 0;
    u64 collided = 0;

    auto drain = [&]()
    {
        Payload out{};
        u64 last_mine = 0;
        for (;;)
        {
            const bool finished = done.load(std::memory_order_acquire);
            if (TrapMailboxTake(mb, &out))
            {
                taken_total.fetch_add(1, std::memory_order_relaxed);
                if (!Consistent(out) || out.a == 0 || out.a > kPosts)
                {
                    torn.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                // Each value is taken at most once across all drains.
                if (seen[out.a].exchange(1, std::memory_order_relaxed) != 0)
                    doubled.fetch_add(1, std::memory_order_relaxed);
                // `consumed` only moves forward, so one drain's takes are
                // strictly increasing (no resurrection of an older value).
                if (out.a <= last_mine)
                    stale.fetch_add(1, std::memory_order_relaxed);
                last_mine = out.a;
            }
            else if (finished)
            {
                return;
            }
        }
    };

    std::thread d1(drain);
    std::thread d2(drain);
    for (u64 n = 1; n <= kPosts; ++n)
    {
        const TrapPostResult r = TrapMailboxPost(mb, Make(n));
        if (r == TrapPostResult::Overwrote)
            ++replaced;
        else if (r == TrapPostResult::Collided)
            ++collided;
    }
    done.store(true, std::memory_order_release);
    d1.join();
    d2.join();

    Payload out{};
    while (TrapMailboxTake(mb, &out))
        taken_total.fetch_add(1, std::memory_order_relaxed);

    EXPECT_EQ(torn.load(), 0u);
    EXPECT_EQ(stale.load(), 0u);
    EXPECT_EQ(doubled.load(), 0u);
    EXPECT_EQ(collided, 0u); // one poster thread: nothing can hold the slot odd
    // No post is taken twice, and every post was taken or replaced. A
    // post can report Overwrote for a value a drain is taking at that very
    // instant (both counted), so the sum may exceed kPosts — never undershoot.
    EXPECT_TRUE(taken_total.load() <= kPosts);
    EXPECT_TRUE(taken_total.load() + replaced >= kPosts);
    EXPECT_TRUE(taken_total.load() > 0u);
}

} // namespace

int main()
{
    TestStates();
    TestStress();
    return duetos_host_test::finish_main("diag_trap_mailbox_g3");
}
