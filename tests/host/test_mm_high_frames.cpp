// High memory in the physical frame allocator (MEM-02). Runs the real
// mm/frame_allocator.cpp on machines with RAM above 1 GiB: user pages come from
// there, everything else (devices, page tables, the heap) stays below 1 GiB.

#include "mm_host_world.h"

#include "mm/kheap.h"
#include "mm/page_ref.h"

#include <cstring>

using namespace duetos;
using namespace mm_world;

namespace
{
constexpr u64 kHighBase = 4 * kGiB;
constexpr u64 kHighBytes = 8 * kMiB;
constexpr u64 kLowFrames = kGiB / kPage;

// Low RAM as on a PC, plus a little RAM at 4 GiB so that a test can use it up.
void Boot(u64 low_mib = 64, u64 high_bytes = kHighBytes)
{
    MemoryMap().clear();
    AddRam(0, 0x9FC00);
    AddRam(kMiB, low_mib * kMiB - kMiB);
    AddRegion(0xB0000000ULL, 0x10000000ULL, mm::kMmapTypeReserved);
    if (high_bytes != 0)
    {
        AddRam(kHighBase, high_bytes);
    }
    mm::FrameAllocatorInit(InfoPhys());
}

bool IsHigh(u64 frame)
{
    return frame >= kGiB;
}

u64 TakeUser()
{
    return mm::AllocateUserFrame().value_or(mm::kNullFrame);
}

void TestNothingHighBeforeEnable()
{
    Boot();
    EXPECT_TRUE(mm::FrameAllocatorHighRam().count == 1);
    EXPECT_FALSE(IsHigh(TakeUser()));
    EXPECT_EQ(mm::TotalFrames(), mm::LowTotalFrames());
}

void TestUserFramesComeFromHighMemory()
{
    Boot();
    const u64 low_total = mm::TotalFrames();
    const u64 low_free = mm::FreeFramesCount();
    mm::FrameAllocatorEnableHighMemory();
    const u64 high = kHighBytes / kPage;
    EXPECT_EQ(mm::TotalFrames(), low_total + high);
    EXPECT_EQ(mm::FreeFramesCount(), low_free + high);
    EXPECT_EQ(mm::LowTotalFrames(), low_total);
    EXPECT_EQ(mm::LowFreeFramesCount(), low_free);

    std::set<u64> seen;
    for (u64 i = 0; i < high; ++i)
    {
        const u64 f = TakeUser();
        EXPECT_TRUE(f >= kHighBase && f < kHighBase + kHighBytes && f % kPage == 0);
        EXPECT_TRUE(seen.insert(f).second);
        std::memset(mm::PhysToVirt(f), 0xA5, kPage); // dirty it for the zeroing check below
    }
    EXPECT_EQ(mm::LowFreeFramesCount(), low_free);
    EXPECT_EQ(mm::FreeFramesCount(), low_free);
    // High memory is used up: carry on in low memory.
    EXPECT_FALSE(IsHigh(TakeUser()));

    // Every frame comes back, and is clean when it is handed out again.
    for (u64 f : seen)
    {
        mm::FreeFrame(f);
    }
    mm::FrameAllocatorDrainPools();
    EXPECT_EQ(mm::FreeFramesCount(), low_free - 1 + high);
    for (u64 i = 0; i < high; ++i)
    {
        const u64 f = TakeUser();
        EXPECT_TRUE(IsHigh(f));
        const auto* bytes = static_cast<const u8*>(mm::PhysToVirt(f));
        EXPECT_TRUE(bytes[0] == 0 && std::memcmp(bytes, bytes + 1, kPage - 1) == 0);
    }
}

// Callers of these give the frame to a 32-bit device or use it as a page table.
void TestEverythingElseStaysLow()
{
    Boot();
    mm::FrameAllocatorEnableHighMemory();
    // Fill this CPU's pools with high frames: they must not leak out below.
    std::vector<u64> frames;
    for (int i = 0; i < 32; ++i)
    {
        frames.push_back(TakeUser());
    }
    for (u64 f : frames)
    {
        EXPECT_TRUE(IsHigh(f));
        mm::FreeFrame(f);
    }
    u64 got = 0;
    while (true)
    {
        const u64 a = mm::AllocateFrame().value_or(0);
        const u64 b = mm::AllocateFrameInRange(0).value_or(0);
        const u64 c = mm::AllocateFrameInRange(4 * kGiB).value_or(0);
        const u64 d = mm::AllocateFrameNode(0).value_or(0);
        const u64 e = mm::AllocateContiguousFrames(3).value_or(0);
        const u64 f = mm::AllocateContiguousFramesInRange(2, 0).value_or(0);
        const u64 g = mm::AllocateContiguousFrames(1).value_or(0);
        for (u64 frame : {a, b, c, d, e, f, g})
        {
            EXPECT_FALSE(IsHigh(frame));
        }
        if (a == 0)
        {
            break;
        }
        ++got;
        EXPECT_TRUE(got < kLowFrames);
    }
    // Low memory is gone, high memory is untouched and still works.
    EXPECT_EQ(mm::LowFreeFramesCount(), u64{0});
    EXPECT_TRUE(IsHigh(TakeUser()));
    // A freed low frame goes back to a low caller, not to a user page.
    mm::FreeFrame(mm::kDirectMapBytes / 32);
    EXPECT_TRUE(IsHigh(TakeUser()));
    EXPECT_EQ(mm::AllocateFrame().value_or(0), mm::kDirectMapBytes / 32);
}

// User pages must not take the last of the memory only the kernel can use.
void TestLowReserve()
{
    Boot();
    mm::FrameAllocatorEnableHighMemory();
    u64 low_taken = 0;
    for (u64 f = TakeUser(); f != 0; f = TakeUser())
    {
        low_taken += IsHigh(f) ? 0 : 1;
    }
    EXPECT_TRUE(low_taken != 0);
    EXPECT_EQ(mm::LowFreeFramesCount(), mm::LowTotalFrames() / 16);
    EXPECT_TRUE(mm::AllocateFrame().has_value());
}

// Without high memory there is nothing to split: user pages may use it all.
void TestNoReserveOnSmallMachine()
{
    Boot(64, 0);
    mm::FrameAllocatorEnableHighMemory();
    while (TakeUser() != 0)
    {
    }
    EXPECT_EQ(mm::FreeFramesCount(), u64{0});
}

void TestGuardsStillHold()
{
    Boot();
    mm::FrameAllocatorEnableHighMemory();
    const u64 f = TakeUser();
    mm::FreeFrame(f);
    EXPECT_PANIC(mm::FreeFrame(f));
    mm::FrameAllocatorDrainPools();
    EXPECT_PANIC(mm::FreeFrame(f));
    EXPECT_PANIC(mm::FreeFrame(0xB0000000ULL));

    // OOM injection reaches user frames too, also when the pool is warm.
    mm::FreeFrame(TakeUser());
    mm::FrameAllocatorSetFailAfter(2);
    EXPECT_TRUE(mm::AllocateUserFrame().has_value());
    EXPECT_FALSE(mm::AllocateUserFrame().has_value());
    EXPECT_TRUE(mm::AllocateUserFrame().has_value());
}

// What the firmware or the kernel keeps for itself is not handed out.
void TestReservedRangesAreSkipped()
{
    MemoryMap().clear();
    AddRam(0, 0x9FC00);
    AddRam(kMiB, 63 * kMiB);
    AddRam(kHighBase, 8 * kMiB);
    AddRegion(kHighBase + 3 * kMiB, 4096, mm::kMmapTypeAcpiNvs); // inside the RAM entry
    mm::FrameAllocatorInit(InfoPhys());
    mm::FrameAllocatorEnableHighMemory();
    u64 high = 0;
    for (u64 f = TakeUser(); IsHigh(f); f = TakeUser())
    {
        EXPECT_FALSE(f >= kHighBase + 2 * kMiB && f < kHighBase + 4 * kMiB);
        ++high;
    }
    EXPECT_EQ(high, 6 * kMiB / kPage);
}

// Copy-on-write, shared mappings and the page cache need a sharer count for
// every frame a user page can be.
void TestHighFramesCanBeShared()
{
    Boot(64);
    mm::FrameAllocatorEnableHighMemory();
    mm::KernelHeapInit();
    const u64 f = TakeUser();
    EXPECT_TRUE(IsHigh(f));
    EXPECT_TRUE(mm::PageRefShare(f));
    EXPECT_EQ(mm::PageRefSharers(f), 1u);
    EXPECT_EQ(mm::PageRefSharers(f + kPage), 0u);
    const u64 free = mm::FreeFramesCount();
    mm::PageRefRelease(f);
    mm::FrameAllocatorDrainPools();
    EXPECT_EQ(mm::FreeFramesCount(), free); // one owner is left
    mm::PageRefRelease(f);
    mm::FrameAllocatorDrainPools();
    EXPECT_EQ(mm::FreeFramesCount(), free + 1);
    EXPECT_FALSE(mm::PageRefShare(mm::kHighMapEndPhys));
}
} // namespace

int main()
{
    RunIsolated("nothing high before enable", TestNothingHighBeforeEnable);
    RunIsolated("user frames come from high memory", TestUserFramesComeFromHighMemory);
    RunIsolated("everything else stays low", TestEverythingElseStaysLow);
    RunIsolated("low reserve", TestLowReserve);
    RunIsolated("no reserve on a small machine", TestNoReserveOnSmallMachine);
    RunIsolated("guards still hold", TestGuardsStillHold);
    RunIsolated("reserved ranges are skipped", TestReservedRangesAreSkipped);
    RunIsolated("high frames can be shared", TestHighFramesCanBeShared);
    return ::duetos_host_test::finish_main("mm_high_frames");
}
