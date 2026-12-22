// Small-object caches give empty blocks back to the kernel heap (MEM-17).
// Real frame allocator + heap + slab: KMalloc(<= 512) is served by the slab
// route caches, KernelHeapDrainBins() is the existing memory-pressure call.

#include "mm_host_world.h"

#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/slab.h"

using namespace duetos;
using namespace mm_world;

namespace
{
constexpr u64 kSlabClasses = 8;
constexpr u64 kSpareBudget = kSlabClasses * (mm::kSlabBytes + 64); // one block per cache

void Boot(u64 mib)
{
    UseQ35Map(mib);
    mm::FrameAllocatorInit(InfoPhys());
    mm::KernelHeapInit();
    mm::KMallocSlabRoutingInit();
}

void TestBurstIsGivenBack()
{
    Boot(512);
    const u64 before = mm::KernelHeapStatsRead().used_bytes;
    std::vector<void*> objs;
    for (int i = 0; i < 10000; ++i)
    {
        objs.push_back(mm::KMalloc(128));
        EXPECT_TRUE(objs.back() != nullptr);
    }
    const u64 peak = mm::KernelHeapStatsRead().used_bytes;
    EXPECT_TRUE(peak - before > 10000 * 128);
    for (void* p : objs)
    {
        mm::KFree(p);
    }
    mm::KernelHeapDrainBins();
    const mm::KernelHeapStats after = mm::KernelHeapStatsRead();
    std::fprintf(stderr, "heap used: before=%llu peak=%llu after=%llu\n", static_cast<unsigned long long>(before),
                 static_cast<unsigned long long>(peak), static_cast<unsigned long long>(after.used_bytes));
    EXPECT_TRUE(after.used_bytes <= before + kSpareBudget);
    EXPECT_EQ(after.routed_live_bytes, u64{0});
    EXPECT_TRUE(after.routed_cached_free_bytes <= kSpareBudget);
}

void TestLiveObjectsSurvive()
{
    Boot(512);
    std::vector<u8*> live;
    std::vector<void*> dead;
    for (int i = 0; i < 6000; ++i)
    {
        auto* p = static_cast<u8*>(mm::KMalloc(200));
        std::memset(p, i & 0xFF, 200);
        if (i % 500 == 0)
        {
            live.push_back(p);
        }
        else
        {
            dead.push_back(p);
        }
    }
    for (void* p : dead)
    {
        mm::KFree(p);
    }
    mm::KernelHeapDrainBins();
    for (size_t k = 0; k < live.size(); ++k)
    {
        const u8 want = static_cast<u8>((k * 500) & 0xFF);
        for (int i = 0; i < 200; ++i)
        {
            EXPECT_EQ(live[k][i], want);
        }
        mm::KFree(live[k]);
    }
    // The cache still works, and still notices a double free.
    void* p = mm::KMalloc(200);
    EXPECT_TRUE(p != nullptr);
    mm::KFree(p);
    EXPECT_PANIC(mm::KFree(p));
}

// A write into a freed object must not escape notice because its block left.
void TestUseAfterFreeIsStillCaught()
{
    Boot(512);
    std::vector<u8*> objs;
    for (int i = 0; i < 2000; ++i)
    {
        objs.push_back(static_cast<u8*>(mm::KMalloc(256)));
    }
    for (u8* p : objs)
    {
        mm::KFree(p);
    }
    objs[1000][64] = 0x77;
    EXPECT_PANIC(
        [&]
        {
            mm::KernelHeapDrainBins();
            for (int i = 0; i < 2000; ++i)
            {
                (void)mm::KMalloc(256);
            }
            return 0;
        }());
}

void TestTrimWhileFourCpusAllocate()
{
    Boot(512);
    const mm::KernelHeapStats start = mm::KernelHeapStatsRead();
    const u64 before = start.used_bytes;
    std::atomic<int> bad{0};
    std::atomic<bool> stop{false};
    std::vector<std::thread> cpus;
    for (u32 cpu = 0; cpu < 4; ++cpu)
    {
        cpus.emplace_back(
            [cpu, &bad]
            {
                t_cpu = cpu;
                const u8 mark = static_cast<u8>(cpu + 1);
                try
                {
                    for (int round = 0; round < 60; ++round)
                    {
                        std::vector<u8*> held;
                        for (int i = 0; i < 300; ++i)
                        {
                            const u64 n = 16 + (static_cast<u64>(i) * 37) % 480;
                            auto* p = static_cast<u8*>(mm::KMalloc(n));
                            if (p == nullptr)
                            {
                                ++bad;
                                continue;
                            }
                            p[0] = mark;
                            p[n - 1] = mark;
                            held.push_back(p);
                        }
                        for (u8* p : held)
                        {
                            bad += (p[0] == mark) ? 0 : 1;
                            mm::KFree(p);
                        }
                    }
                }
                catch (const HostPanic& p)
                {
                    std::fprintf(stderr, "cpu %u: %s\n", cpu, p.what.c_str());
                    ++bad;
                }
            });
    }
    std::thread trimmer(
        [&]
        {
            t_cpu = 5;
            try
            {
                while (!stop.load())
                {
                    mm::KernelHeapDrainBins();
                }
            }
            catch (const HostPanic& p)
            {
                std::fprintf(stderr, "trimmer: %s\n", p.what.c_str());
                ++bad;
            }
        });
    for (auto& t : cpus)
    {
        t.join();
    }
    stop = true;
    trimmer.join();
    EXPECT_EQ(bad.load(), 0);
    mm::KernelHeapDrainBins();
    const mm::KernelHeapStats after = mm::KernelHeapStatsRead();
    EXPECT_EQ(after.routed_live_bytes, u64{0});
    EXPECT_TRUE(after.used_bytes <= before + kSpareBudget);
    // No CPU's count is lost: the boot self-test compares these exactly.
    constexpr u64 kOps = 4 * 60 * 300;
    EXPECT_EQ(after.routed_alloc_count - start.routed_alloc_count, kOps);
    EXPECT_EQ(after.routed_free_count - start.routed_free_count, kOps);
}
} // namespace

int main()
{
    RunIsolated("burst is given back", TestBurstIsGivenBack);
    RunIsolated("live objects survive", TestLiveObjectsSurvive);
    RunIsolated("use after free is still caught", TestUseAfterFreeIsStillCaught);
    RunIsolated("trim while four cpus allocate", TestTrimWhileFourCpusAllocate);
    return ::duetos_host_test::finish_main("mm_slab_trim");
}
