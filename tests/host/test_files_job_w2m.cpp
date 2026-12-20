/*
 * Hosted test for kernel/apps/files_job.h (wave-2 lane w2m).
 *
 * Files hands every trash move / restore (Y-confirm, F4, context menu,
 * drop target) to one worker through SingleJobSlot, driven under
 * CompositorLock. Requests while a job is in flight must be refused, never
 * run alongside it or overwrite the job the worker is reading; a failed
 * worker start must free the slot. A std::mutex stands in for the
 * compositor lock; requester threads race to start jobs, each started job
 * runs on its own worker thread (like SchedCreate).
 */

#include "apps/files_job.h"
#include "host_test_helper.h"

#include <atomic>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using duetos::u32;
using duetos::apps::files::SingleJobSlot;

struct Job
{
    u32 id;
    u32 payload[64]; // the worker checks it never changes mid-job
};

std::mutex g_lock; // the "CompositorLock"
SingleJobSlot<Job> g_slot;
std::atomic<int> g_running{0};
std::atomic<int> g_max_running{0};
std::atomic<int> g_torn{0};
std::atomic<int> g_done{0};

void Worker()
{
    const int now = g_running.fetch_add(1) + 1;
    int prev = g_max_running.load();
    while (now > prev && !g_max_running.compare_exchange_weak(prev, now))
    {
    }
    const Job& job = g_slot.Current(); // read without the lock, as Files does
    for (int spin = 0; spin < 200; ++spin)
    {
        for (u32 i = 0; i < 64; ++i)
        {
            if (job.payload[i] != job.id)
                g_torn.fetch_add(1);
        }
    }
    g_running.fetch_sub(1);
    std::lock_guard<std::mutex> hold(g_lock);
    g_slot.Finish();
    g_done.fetch_add(1);
}

void TestOneJobAtATime()
{
    constexpr int kRequesters = 4;
    constexpr int kTries = 1000;
    std::atomic<int> started{0};
    std::atomic<int> refused{0};
    std::mutex workers_lock;
    std::vector<std::thread> workers;
    std::vector<std::thread> requesters;
    for (int r = 0; r < kRequesters; ++r)
    {
        requesters.emplace_back(
            [&, r]
            {
                for (int i = 0; i < kTries; ++i)
                {
                    Job j{};
                    j.id = static_cast<u32>(r * kTries + i + 1);
                    for (u32 k = 0; k < 64; ++k)
                        j.payload[k] = j.id;
                    std::lock_guard<std::mutex> hold(g_lock);
                    if (!g_slot.TryStart(j))
                    {
                        refused.fetch_add(1);
                        continue;
                    }
                    started.fetch_add(1);
                    std::lock_guard<std::mutex> wl(workers_lock);
                    workers.emplace_back(Worker);
                }
            });
    }
    for (auto& t : requesters)
        t.join();
    for (auto& t : workers)
        t.join();
    EXPECT_TRUE(started.load() > 0);
    EXPECT_TRUE(refused.load() > 0); // busy requests were refused, not queued
    EXPECT_EQ(started.load() + refused.load(), kRequesters * kTries);
    EXPECT_EQ(g_done.load(), started.load());
    EXPECT_EQ(g_max_running.load(), 1); // never two jobs at once
    EXPECT_EQ(g_torn.load(), 0);        // the in-flight job was never overwritten
    EXPECT_FALSE(g_slot.Busy());
}

// L05: a paste job is started from stack buffers (the built source and
// destination paths) that die when the caller returns; the slot must own
// its own copy, so scribbling the caller's job cannot change Current().
void TestJobCopiedByValue()
{
    SingleJobSlot<Job> slot;
    {
        Job j{};
        j.id = 7;
        for (u32 k = 0; k < 64; ++k)
            j.payload[k] = 0xC0FFEEu + k;
        EXPECT_TRUE(slot.TryStart(j));
        j.id = 99;
        for (u32 k = 0; k < 64; ++k)
            j.payload[k] = 0;
    }
    const Job& cur = slot.Current();
    EXPECT_EQ(cur.id, 7u);
    bool same = true;
    for (u32 k = 0; k < 64; ++k)
        same = same && cur.payload[k] == 0xC0FFEEu + k;
    EXPECT_TRUE(same);
    slot.Finish();
    EXPECT_FALSE(slot.Busy());
}

void TestAbortFreesSlot()
{
    SingleJobSlot<Job> slot;
    Job j{};
    j.id = 7;
    EXPECT_TRUE(slot.TryStart(j));
    EXPECT_TRUE(slot.Busy());
    EXPECT_FALSE(slot.TryStart(j));
    slot.Abort(); // worker could not be created
    EXPECT_FALSE(slot.Busy());
    j.id = 8;
    EXPECT_TRUE(slot.TryStart(j));
    EXPECT_EQ(slot.Current().id, 8u);
    slot.Finish();
    EXPECT_FALSE(slot.Busy());
}

} // namespace

int main()
{
    TestOneJobAtATime();
    TestAbortFreesSlot();
    TestJobCopiedByValue();
    return ::duetos_host_test::finish_main("files_job_w2m");
}
