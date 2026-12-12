/*
 * Hosted test for kernel/shell/shell_depth.cpp (wave-2 lane w2m).
 *
 * Dispatch runs on several tasks at once (keyboard / serial / terminal /
 * OSK ShellSubmit and the drsh network task). Its recursion caps used to be
 * function-local statics shared by all of them; two tasks bumping one
 * non-atomic counter could lose an update and wrap it. DispatchChain gives
 * every invocation chain (one task) its own depths. Two threads here run
 * nested chains concurrently and must only ever see their own depth.
 * Build under TSan as well as ASan.
 */

#include "shell/shell_depth.h"

#include <atomic>
#include <cstdio>
#include <functional>
#include <thread>

namespace
{

thread_local duetos::u64 t_key = 0;
std::atomic<duetos::u64> g_next_key{100};

} // namespace

namespace duetos::core::shell::internal
{
u64 ShellChainKey()
{
    if (t_key == 0)
        t_key = g_next_key.fetch_add(1);
    return t_key;
}
} // namespace duetos::core::shell::internal

namespace
{

using namespace duetos;
using namespace duetos::core::shell::internal;

std::atomic<int> g_failures{0};

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        g_failures.fetch_add(1);
    }
}

// Models Dispatch's nesting: each level holds a DispatchChain and bumps
// the pipe depth for the nested call, the way the pipe path does.
bool Nest(u32 level, u32 max_level)
{
    DispatchChain chain;
    if (!chain.Ok())
        return false;
    DispatchDepths& d = chain.Depths();
    if (d.pipe != level)
        return false; // saw another chain's depth
    if (level == max_level)
        return true;
    ++d.pipe;
    ++d.history;
    const bool ok = Nest(level + 1, max_level);
    --d.history;
    --d.pipe;
    return ok && d.pipe == level && d.history == level;
}

void TestTwoThreadsDispatchConcurrently()
{
    constexpr int kIters = 20000;
    std::atomic<bool> go{false};
    auto worker = [&](u32 max_level, const char* name)
    {
        while (!go.load())
        {
        }
        bool ok = true;
        for (int i = 0; i < kIters && ok; ++i)
            ok = Nest(0, max_level);
        Check(ok, name);
    };
    std::thread a(worker, 5u, "thread-a-own-depths");
    std::thread b(worker, 3u, "thread-b-own-depths");
    go.store(true);
    a.join();
    b.join();
    Check(DispatchChainSlotsInUse() == 0, "slots-freed-after-threads");
}

void TestHeldChainIsInvisibleToOtherTask()
{
    // Thread A holds a chain at history depth 3; a chain on thread B
    // starts at 0 and a nested chain on A still sees 3.
    std::atomic<int> phase{0};
    std::thread a(
        [&]
        {
            DispatchChain outer;
            Check(outer.Ok(), "a-outer-ok");
            outer.Depths().history = 3;
            phase.store(1);
            while (phase.load() != 2)
            {
            }
            DispatchChain inner;
            Check(inner.Ok() && inner.Depths().history == 3, "a-nested-joins-own-chain");
        });
    while (phase.load() != 1)
    {
    }
    std::thread b(
        [&]
        {
            DispatchChain c;
            Check(c.Ok() && c.Depths().history == 0 && c.Depths().pipe == 0 && c.Depths().source == 0,
                  "b-starts-fresh");
            phase.store(2);
        });
    b.join();
    a.join();
    Check(DispatchChainSlotsInUse() == 0, "slots-freed");
}

void TestSlotsExhaustedFailsClosed()
{
    // Fill every slot from distinct threads, then one more must fail.
    std::atomic<u32> claimed{0};
    std::atomic<bool> release{false};
    std::thread holders[kDispatchChainSlots];
    for (auto& t : holders)
    {
        t = std::thread(
            [&]
            {
                DispatchChain c;
                if (c.Ok())
                    claimed.fetch_add(1);
                while (!release.load())
                {
                }
            });
    }
    while (claimed.load() != kDispatchChainSlots)
    {
    }
    std::thread extra(
        [&]
        {
            DispatchChain c;
            Check(!c.Ok(), "full-table-refuses");
        });
    extra.join();
    release.store(true);
    for (auto& t : holders)
        t.join();
    Check(DispatchChainSlotsInUse() == 0, "slots-freed-after-full");
}

} // namespace

int main()
{
    TestTwoThreadsDispatchConcurrently();
    TestHeldChainIsInvisibleToOtherTask();
    TestSlotsExhaustedFailsClosed();
    if (g_failures.load() != 0)
    {
        std::fprintf(stderr, "shell_depth_w2m: %d failure(s)\n", g_failures.load());
        return 1;
    }
    std::printf("shell_depth_w2m: PASS\n");
    return 0;
}
