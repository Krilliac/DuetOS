// Page zeroing and freed-page poison in mm/frame_allocator.cpp (MEM-10).
//   - neither 4 KiB fill happens while the one global frame lock is held;
//   - no caller ever sees old page contents, whichever way it allocates;
//   - a freed page always reads back as poison;
//   - bad frees still panic, and before they damage someone else's page.

#include "mm_host_world.h"

#include "mm/frame_allocator.h"


using namespace duetos;
using namespace mm_world;

namespace
{
u8* Page(mm::PhysAddr phys)
{
    return static_cast<u8*>(mm::PhysToVirt(phys));
}

bool PageIs(mm::PhysAddr phys, u8 value)
{
    const u8* p = Page(phys);
    for (u64 i = 0; i < kPage; ++i)
    {
        if (p[i] != value)
        {
            return false;
        }
    }
    return true;
}

void Boot(u64 mib)
{
    UseQ35Map(mib);
    mm::FrameAllocatorInit(InfoPhys());
}

// Watches one page across every lock hold: contents at release must equal
// contents at acquire, or something filled the page under the lock.
class LockHoldWatch
{
  public:
    explicit LockHoldWatch(mm::PhysAddr phys)
    {
        t_on_acquire = [this, phys] { std::memcpy(m_before, Page(phys), kPage); };
        t_on_release = [this, phys]
        {
            ++m_holds;
            m_changed = m_changed || std::memcmp(m_before, Page(phys), kPage) != 0;
        };
    }
    ~LockHoldWatch()
    {
        t_on_acquire = nullptr;
        t_on_release = nullptr;
    }
    bool ChangedUnderLock() const { return m_changed; }
    int Holds() const { return m_holds; }

  private:
    u8 m_before[kPage] = {};
    int m_holds = 0;
    bool m_changed = false;
};

void TestFillsRunWithoutTheLock()
{
    Boot(512);
    const mm::PhysAddr a = mm::AllocateFrame().value();
    std::memset(Page(a), 0x5A, kPage);
    {
        LockHoldWatch watch(a);
        mm::FreeFrame(a);
        EXPECT_TRUE(watch.Holds() > 0);
        EXPECT_FALSE(watch.ChangedUnderLock());
    }
    EXPECT_TRUE(PageIs(a, mm::kFreedPagePoison));
    {
        // From the per-CPU pool.
        LockHoldWatch watch(a);
        EXPECT_EQ(mm::AllocateFrame().value(), a);
        EXPECT_TRUE(watch.Holds() > 0);
        EXPECT_FALSE(watch.ChangedUnderLock());
    }
    EXPECT_TRUE(PageIs(a, 0));

    // From the bitmap.
    std::memset(Page(a), 0x5A, kPage);
    mm::FreeFrame(a);
    mm::FrameAllocatorDrainPools();
    {
        LockHoldWatch watch(a);
        EXPECT_EQ(mm::AllocateFrame().value(), a);
        EXPECT_FALSE(watch.ChangedUnderLock());
    }
    EXPECT_TRUE(PageIs(a, 0));

    // A run of pages: this is the long one, 4 KiB per page.
    const mm::PhysAddr run = mm::AllocateContiguousFrames(64).value();
    std::memset(Page(run), 0x5A, 64 * kPage);
    {
        LockHoldWatch watch(run + 63 * kPage);
        mm::FreeContiguousFrames(run, 64);
        EXPECT_FALSE(watch.ChangedUnderLock());
    }
    for (u64 i = 0; i < 64; ++i)
    {
        EXPECT_TRUE(PageIs(run + i * kPage, mm::kFreedPagePoison));
    }
}

template <typename Alloc> void ExpectZeroedPages(Alloc alloc, bool drain_pools)
{
    std::vector<mm::PhysAddr> frames;
    for (int i = 0; i < 64; ++i)
    {
        frames.push_back(mm::AllocateFrame().value());
        std::memset(Page(frames.back()), 0xA5, kPage);
    }
    for (mm::PhysAddr f : frames)
    {
        mm::FreeFrame(f);
    }
    if (drain_pools)
    {
        mm::FrameAllocatorDrainPools();
    }
    std::set<mm::PhysAddr> seen;
    for (int i = 0; i < 64; ++i)
    {
        const mm::PhysAddr f = alloc();
        EXPECT_TRUE(PageIs(f, 0));
        EXPECT_TRUE(seen.insert(f).second);
    }
    for (mm::PhysAddr f : seen)
    {
        mm::FreeFrame(f);
    }
}

void TestNoCallerSeesOldContents()
{
    Boot(512);
    for (bool drain : {false, true})
    {
        ExpectZeroedPages([] { return mm::AllocateFrame().value(); }, drain);
        ExpectZeroedPages([] { return mm::AllocateFrameNode(0).value(); }, drain);
        ExpectZeroedPages([] { return mm::AllocateFrameInRange(256 * kMiB).value(); }, drain);
        ExpectZeroedPages([] { return mm::AllocateContiguousFrames(1).value(); }, drain);
    }
}

void TestBadFreesStillPanic()
{
    Boot(512);
    const mm::PhysAddr a = mm::AllocateFrame().value();
    EXPECT_PANIC(mm::FreeFrame(a + 8));
    EXPECT_PANIC(mm::FreeFrame(2 * kMiB)); // kernel image
    mm::FreeFrame(a);
    EXPECT_PANIC(mm::FreeFrame(a)); // still in the per-CPU pool
    mm::FrameAllocatorDrainPools();
    EXPECT_PANIC(mm::FreeFrame(a)); // back in the bitmap

    const mm::PhysAddr pt = mm::AllocateFrame().value();
    std::memset(Page(pt), 0x33, kPage);
    mm::FrameAllocatorRegisterKernelPt(pt);
    EXPECT_PANIC(mm::FreeFrame(pt));
    EXPECT_TRUE(PageIs(pt, 0x33)); // a refused free must not poison a live table

    // One page of the run is already free: refuse before touching the others.
    const mm::PhysAddr run = mm::AllocateContiguousFrames(4).value();
    std::memset(Page(run), 0x44, 4 * kPage);
    mm::FreeFrame(run + 3 * kPage);
    mm::FrameAllocatorDrainPools();
    EXPECT_PANIC(mm::FreeContiguousFrames(run, 4));
    EXPECT_TRUE(PageIs(run, 0x44));
}

// A frame parked by one CPU and freed again by another is a double free too.
void TestDoubleFreeOnAnotherCpuPanics()
{
    Boot(512);
    const mm::PhysAddr a = mm::AllocateFrame().value();
    t_cpu = 1;
    mm::FreeFrame(a);
    t_cpu = 2;
    EXPECT_PANIC(mm::FreeFrame(a));
}

// Failing RAM is neither written to nor handed out again.
void TestBadRamStaysOut()
{
    Boot(512);
    const u64 before = mm::FreeFramesCount();
    const mm::PhysAddr one = mm::AllocateFrame().value();
    const mm::PhysAddr run = mm::AllocateContiguousFrames(4).value();
    std::memset(Page(one), 0x21, kPage);
    std::memset(Page(run), 0x21, 4 * kPage);
    BadFrames() = {one, run + kPage};
    mm::FreeFrame(one);
    mm::FreeContiguousFrames(run, 4);
    mm::FrameAllocatorDrainPools();
    EXPECT_TRUE(PageIs(one, 0x21));
    EXPECT_TRUE(PageIs(run + kPage, 0x21));
    EXPECT_TRUE(PageIs(run, mm::kFreedPagePoison));
    EXPECT_EQ(mm::FreeFramesCount(), before - 2);
}

void TestFourCpusNeverShareOrLeakAPage()
{
    Boot(512);
    const u64 before = mm::FreeFramesCount();
    std::atomic<int> bad{0};
    std::vector<std::thread> cpus;
    for (u32 cpu = 0; cpu < 4; ++cpu)
    {
        cpus.emplace_back(
            [cpu, &bad]
            {
                t_cpu = cpu;
                const u8 mark = static_cast<u8>(0x10 + cpu);
                try
                {
                    for (int round = 0; round < 300; ++round)
                    {
                        mm::PhysAddr held[12];
                        for (auto& f : held)
                        {
                            f = mm::AllocateFrame().value();
                            bad += PageIs(f, 0) ? 0 : 1;
                            std::memset(Page(f), mark, kPage);
                        }
                        for (auto f : held)
                        {
                            bad += PageIs(f, mark) ? 0 : 1;
                            mm::FreeFrame(f);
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
    mm::FrameAllocatorDrainPools();
    EXPECT_EQ(mm::FreeFramesCount(), before);
}
} // namespace

int main()
{
    RunIsolated("fills run without the lock", TestFillsRunWithoutTheLock);
    RunIsolated("no caller sees old contents", TestNoCallerSeesOldContents);
    RunIsolated("bad frees still panic", TestBadFreesStillPanic);
    RunIsolated("double free on another cpu", TestDoubleFreeOnAnotherCpuPanics);
    RunIsolated("bad ram stays out", TestBadRamStaysOut);
    RunIsolated("four cpus", TestFourCpusNeverShareOrLeakAPage);
    return ::duetos_host_test::finish_main("mm_frame_fill");
}
