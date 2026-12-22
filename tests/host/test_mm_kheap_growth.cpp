// The kernel heap starts small, grows when it runs out and gives memory back
// (MEM-03). Real frame allocator + heap + slab. The heap used to take 128 MiB
// at boot on every machine and return null for good once that was used.

#include "mm_host_world.h"

#include "mm/frame_allocator.h"
#include "mm/kheap.h"

using namespace duetos;
using namespace mm_world;

namespace
{
void Boot(u64 mib)
{
    UseQ35Map(mib);
    mm::FrameAllocatorInit(InfoPhys());
    mm::KernelHeapInit();
}

u64 FreeBytes()
{
    mm::FrameAllocatorDrainPools();
    return mm::FreeFramesCount() * kPage;
}

void ExpectStatsAddUp()
{
    const mm::KernelHeapStats s = mm::KernelHeapStatsRead();
    EXPECT_EQ(s.used_bytes + s.free_bytes, s.pool_bytes);
}

void TestBootTakesLittle()
{
    UseQ35Map(512);
    mm::FrameAllocatorInit(InfoPhys());
    const u64 before = FreeBytes();
    mm::KernelHeapInit();
    EXPECT_TRUE(before - FreeBytes() <= 24 * kMiB);
}

void TestGrowsPastTheOldLimitAndShrinks()
{
    Boot(1024);
    const u64 at_boot = FreeBytes();
    std::vector<u8*> blocks;
    for (int i = 0; i < 160; ++i)
    {
        auto* p = static_cast<u8*>(mm::KMalloc(kMiB));
        if (p == nullptr)
        {
            std::fprintf(stderr, "KMalloc returned null after %d MiB\n", i);
            break;
        }
        std::memset(p, i, kMiB);
        blocks.push_back(p);
    }
    EXPECT_EQ(blocks.size(), size_t{160});
    ExpectStatsAddUp();
    for (size_t i = 0; i < blocks.size(); ++i)
    {
        EXPECT_EQ(blocks[i][0], static_cast<u8>(i));
        EXPECT_EQ(blocks[i][kMiB - 1], static_cast<u8>(i));
        mm::KFree(blocks[i]);
    }
    ExpectStatsAddUp();
    // One spare step may stay for the next burst; the pressure call takes it.
    EXPECT_TRUE(FreeBytes() + 9 * kMiB >= at_boot);
    mm::KernelHeapDrainBins();
    EXPECT_EQ(FreeBytes(), at_boot);
}

void TestOneLargeRequest()
{
    Boot(1024);
    auto* p = static_cast<u8*>(mm::KMalloc(150 * kMiB));
    EXPECT_TRUE(p != nullptr);
    if (p != nullptr)
    {
        p[0] = 1;
        p[150 * kMiB - 1] = 2;
        mm::KFree(p);
    }
    // Sizes no machine can satisfy are refused, not wrapped.
    EXPECT_TRUE(mm::KMalloc(~u64{0}) == nullptr);
    EXPECT_TRUE(mm::KMalloc(~u64{0} - 64) == nullptr);
    EXPECT_TRUE(mm::KMalloc(2 * kGiB) == nullptr);
}

void TestChecksHoldInGrownMemory()
{
    Boot(1024);
    std::vector<u8*> blocks;
    for (int i = 0; i < 40; ++i)
    {
        blocks.push_back(static_cast<u8*>(mm::KMalloc(kMiB)));
    }
    // Memory the heap does not own.
    const mm::PhysAddr foreign = mm::AllocateFrame().value();
    EXPECT_PANIC(mm::KFree(static_cast<u8*>(mm::PhysToVirt(foreign)) + 64));
    int on_stack = 0;
    EXPECT_PANIC(mm::KFree(&on_stack));
    // Overflow and double free in the last block handed out (a grown segment).
    u8* last = blocks.back();
    const u8 saved = last[kMiB];
    last[kMiB] = static_cast<u8>(~saved);
    EXPECT_PANIC(mm::KFree(last));
    last[kMiB] = saved;
    mm::KFree(last);
    EXPECT_PANIC(mm::KFree(last));
    // Freed memory is poisoned.
    EXPECT_EQ(last[4096], u8{0xDE});
    // A second free of a block whose memory already left the heap.
    void* large = mm::KMalloc(20 * kMiB);
    mm::KFree(large);
    EXPECT_PANIC(mm::KFree(large));
    // Live grown blocks show up in the leak ranking.
    mm::HeapLeakEntry top[8];
    const u32 n = mm::KernelHeapTopAllocators(top, 8);
    u64 bytes = 0;
    for (u32 i = 0; i < n; ++i)
    {
        bytes += top[i].bytes;
    }
    EXPECT_TRUE(bytes >= 39 * kMiB);
}

// A runaway user of the heap must not take the whole machine with it.
void TestGrowthIsCapped()
{
    Boot(512);
    u64 got = 0;
    while (got < 512 && mm::KMalloc(kMiB) != nullptr)
    {
        ++got;
    }
    std::fprintf(stderr, "heap refused after %llu MiB of 512\n", static_cast<unsigned long long>(got));
    EXPECT_TRUE(got >= 100);
    EXPECT_TRUE(got <= 256);
    EXPECT_TRUE(FreeBytes() >= 200 * kMiB);
}

// No long run of free frames left: small requests still grow the heap, a large
// one fails cleanly, and the machine recovers when memory comes back.
void TestFragmentedMemory()
{
    Boot(512);
    std::vector<mm::PhysAddr> all;
    while (auto r = mm::AllocateFrame())
    {
        all.push_back(r.value());
    }
    // Free 256 KiB out of every 512 KiB.
    std::vector<mm::PhysAddr> kept;
    for (mm::PhysAddr f : all)
    {
        if ((f / (256 * kKiB)) % 2 == 0)
        {
            mm::FreeFrame(f);
        }
        else
        {
            kept.push_back(f);
        }
    }
    mm::FrameAllocatorDrainPools();
    // Falling back to a smaller step is normal and must not log a warning.
    const u64 logged = LogLines().load();
    std::vector<void*> small;
    for (u64 used = 0; used < 20 * kMiB; used += 64 * kKiB)
    {
        void* p = mm::KMalloc(64 * kKiB);
        if (p == nullptr)
        {
            break;
        }
        small.push_back(p);
    }
    EXPECT_EQ(small.size(), size_t{320});
    EXPECT_EQ(LogLines().load(), logged);
    EXPECT_TRUE(mm::KMalloc(4 * kMiB) == nullptr);
    EXPECT_TRUE(LogLines().load() > logged); // a refusal is still reported
    for (mm::PhysAddr f : kept)
    {
        mm::FreeFrame(f);
    }
    void* large = mm::KMalloc(4 * kMiB);
    EXPECT_TRUE(large != nullptr);
    mm::KFree(large);
    for (void* p : small)
    {
        mm::KFree(p);
    }
    ExpectStatsAddUp();
}

void TestFourCpusGrowAndShrink()
{
    Boot(1024);
    const u64 at_boot = FreeBytes();
    std::atomic<int> bad{0};
    std::vector<std::thread> cpus;
    for (u32 cpu = 0; cpu < 4; ++cpu)
    {
        cpus.emplace_back(
            [cpu, &bad]
            {
                t_cpu = cpu;
                try
                {
                    for (int round = 0; round < 12; ++round)
                    {
                        std::vector<u8*> held;
                        for (int i = 0; i < 20; ++i)
                        {
                            const u64 n = 600 * kKiB + static_cast<u64>(i) * 4096 + cpu * 512;
                            auto* p = static_cast<u8*>(mm::KMalloc(n));
                            if (p == nullptr)
                            {
                                ++bad;
                                continue;
                            }
                            p[0] = static_cast<u8>(cpu);
                            p[n - 1] = static_cast<u8>(cpu);
                            held.push_back(p);
                        }
                        for (u8* p : held)
                        {
                            bad += (p[0] == cpu) ? 0 : 1;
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
    for (auto& t : cpus)
    {
        t.join();
    }
    EXPECT_EQ(bad.load(), 0);
    mm::KernelHeapDrainBins();
    EXPECT_EQ(FreeBytes(), at_boot);
    ExpectStatsAddUp();
}
} // namespace

int main()
{
    RunIsolated("boot takes little", TestBootTakesLittle);
    RunIsolated("grows past the old limit and shrinks", TestGrowsPastTheOldLimitAndShrinks);
    RunIsolated("one large request", TestOneLargeRequest);
    RunIsolated("checks hold in grown memory", TestChecksHoldInGrownMemory);
    RunIsolated("growth is capped", TestGrowthIsCapped);
    RunIsolated("fragmented memory", TestFragmentedMemory);
    RunIsolated("four cpus", TestFourCpusGrowAndShrink);
    return ::duetos_host_test::finish_main("mm_kheap_growth");
}
